/*
 * What a file does with the collections that a program gives once. `NAMES.add(x)` is easy to see; under another name, in an
 * object, by a function that is given it, the change stands somewhere else. So it is asked the other way round: every use of
 * a collection has to be known, as one that reads it, or as one that puts something into it, which is then written down.
 */
import ts from 'typescript';
import { unwrap } from './uranus-ts-symbols.ts';
import { declarationOf, each, isLiteral, usesIn, type Declared } from './uranus-ts-text.ts';

/* A name of another file, `NAMES` of `./names`; `*` for whatever it exports. */
export interface Taken { readonly from: string; readonly name: string }
/* The same, changed here: given anew, or perhaps changed in itself; `own`: by which name of the file. */
export interface Touched extends Taken { readonly isGiven: boolean; readonly own?: string }
/* Names of the file, names that it exports by `exports.NAMES`, and names of others. */
export interface Changes { readonly loose: ReadonlySet<string>; readonly exported: ReadonlySet<string>; readonly elsewhere: readonly Touched[] }
/* What a collection is asked for: what is in it, or its keys; null where that is not seen. */
export type Kind = 'list' | 'keyed' | null;
/* What is put into a collection: one thing, or all that is in another, `isMany`; whether the collection is asked for it, or it only stands under a key; and whether it is that from then on, `NAMES = more`. */
export interface Put { readonly what: ts.Expression; readonly isMany: boolean; readonly isAsked: boolean; readonly isAnew?: boolean }
/* Where a collection stands from a name: `["names"]` for `config.names` from `config`. `isDeep`: its parts may be collections too; `isPart`: one of them is meant. */
export interface At { readonly path: readonly string[]; readonly isDeep: boolean; readonly isPart?: boolean }
/* A function or a class of another file that is given one, as which argument; and a function that gives one back. */
export interface Passed extends At { readonly called: ts.Expression; readonly index: number }
export interface Returned extends At { readonly by: ts.SignatureDeclaration }
/* What is written down while a file is gone through, and how many uses were looked at for it. */
export interface Notes { readonly puts: Put[]; readonly passed: Passed[]; readonly returned: Returned[]; looks: number }
/* What is read of a file to say so. */
export interface FileRead { readonly source: ts.SourceFile; readonly imports: ReadonlyMap<string, Taken>; readonly declared: Declared }

/* Steps of a path that no key names: whatever the key is, and what a function gives back. */
export const [ANY, CALLED] = ['*', '()'];
/* How `this` is asked for among the names of a file. */
export const SELF = 'this';
export const CHANGERS: ReadonlySet<string> = new Set(['add', 'push', 'unshift', 'splice', 'set', 'delete', 'clear', 'fill', 'pop', 'shift', 'copyWithin']);
/* Those that put nothing into it. */
const SHRINKERS: ReadonlySet<string> = new Set(['clear', 'copyWithin', 'delete', 'pop', 'shift']);
/* Functions of a library that put all of one collection into another, `Object.assign(MAP, x)`, `_.merge(MAP, x)`; that take something out of one; and that change it in some other way. */
const JOINERS: ReadonlySet<string> = new Set(['assign', 'assignIn', 'extend', 'merge', 'mergeWith', 'defaults', 'defaultsDeep']);
const TAKERS: ReadonlySet<string> = new Set(['pull', 'pullAll', 'pullAt', 'remove', 'unset']);
const GIVERS: ReadonlySet<string> = new Set([...CHANGERS, 'update', 'defineProperty', 'defineProperties', 'setPrototypeOf', 'call', 'apply', 'bind']);
const COPIES: ReadonlySet<string> = new Set(['Set', 'Map', 'Array', 'WeakSet', 'URLSearchParams']);
const DEEPEST = 6;
const WHOLE = 'default';

const isAccess = (node: ts.Node): node is ts.PropertyAccessExpression | ts.ElementAccessExpression => ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node);
/* What says something of an expression, or waits for it, and gives the same: `(LIST)`, `LIST as const`, `LIST!`, `await LIST`. */
const isAround = (node: ts.Node): node is ts.Expression => ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isSatisfiesExpression(node) || ts.isNonNullExpression(node) ||
  ts.isTypeAssertionExpression(node) || ts.isAwaitExpression(node);
/* The key that an access reads, and that a name in a pattern or an object stands for; null for one that is not written out. */
export const keyOf = (node: ts.Node): string | null => {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  return ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) ? node.argumentExpression.text : null;
};
export const nameOf = (name: ts.Node | undefined): string | null => (name && (ts.isIdentifier(name) || ts.isPrivateIdentifier(name) || ts.isStringLiteralLike(name) || ts.isNumericLiteral(name)) ? name.text : null);
const isAssignment = ({ kind }: ts.Node): boolean => kind >= ts.SyntaxKind.FirstAssignment && kind <= ts.SyntaxKind.LastAssignment;
/* `a = b`, and `a ||= b`, `a ??= b`, `a &&= b`: what is given is all of the other. */
const GIVES: readonly ts.SyntaxKind[] = [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.AmpersandAmpersandEqualsToken];
/* An expression with all that is said of it where it stands. */
const outermost = (node: ts.Expression): ts.Expression => (isAround(node.parent) ? outermost(node.parent) : node);
/* Whether an expression is given a value where it stands: `a = …`, `a += …`, `a++`, `delete a`, `for (a of …)`. */
function isGiven(node: ts.Node): boolean {
  const { parent } = node;
  if (ts.isBinaryExpression(parent)) return parent.left === node && isAssignment(parent.operatorToken);
  if (ts.isDeleteExpression(parent)) return true;
  if (ts.isPrefixUnaryExpression(parent) || ts.isPostfixUnaryExpression(parent)) return parent.operator === ts.SyntaxKind.PlusPlusToken || parent.operator === ts.SyntaxKind.MinusMinusToken;
  return (ts.isForOfStatement(parent) || ts.isForInStatement(parent)) && parent.initializer === node;
}
const isWhole = (node: ts.Expression): boolean => {
  const base = isAccess(node) && keyOf(node) === 'exports' ? unwrap(node.expression) : null;
  return base !== null && ts.isIdentifier(base) && base.text === 'module';
};
/* The name of an export where the file names one: `NAMES` of `exports.NAMES` and of `module.exports.NAMES`. */
function exportNamed(node: ts.Node): string | null {
  const base = isAccess(node) ? unwrap(node.expression) : null;
  return base && ((ts.isIdentifier(base) && base.text === 'exports') || isWhole(base)) ? keyOf(node) : null;
}
const isExport = (node: ts.Expression): boolean => isWhole(node) || exportNamed(node) !== null;
/* The function that a declaration declares, `const add = () => …` too, and what makes one of a class. */
export function functionOf(node: ts.Node | undefined): ts.SignatureDeclaration | undefined {
  if (!node) return undefined;
  if (ts.isVariableDeclaration(node)) return node.initializer && functionOf(unwrap(node.initializer));
  if (ts.isClassLike(node)) return node.members.find(ts.isConstructorDeclaration);
  return ts.isFunctionLike(node) ? node : undefined;
}

/* The uses of one thing by the keys that are read of it, so that those of `app.locals.names` are found without going through all of `app`. */
interface Use { readonly use: ts.Expression; readonly upTo: ts.Expression }
class ByField {
  private readonly uses: readonly Use[];
  private fields: ReadonlyMap<string | null, ByField> | null = null;
  constructor(uses: readonly Use[]) { this.uses = uses; }
  /* By the key that comes next; null where none does, or one that is not written out. */
  private split(): ReadonlyMap<string | null, ByField> {
    const found = new Map<string | null, Use[]>();
    this.uses.forEach(one => {
      const upTo = outermost(one.upTo);
      const { parent } = upTo;
      const key = isAccess(parent) && parent.expression === upTo ? keyOf(parent) : null;
      const next = key !== null && isAccess(parent) ? { use: one.use, upTo: parent } : one;
      const others = found.get(key);
      if (others) others.push(next);
      else found.set(key, [next]);
    });
    return new Map([...found].map(([key, uses]) => [key, new ByField(uses)]));
  }
  /* The uses that may be of what stands under a path, or of something that has it. */
  under([key, ...rest]: readonly string[]): readonly ts.Expression[] {
    if (key === undefined || key === ANY || key === CALLED) return this.uses.map(({ use }) => use);
    this.fields ??= this.split();
    return [...this.fields.get(null)?.under([]) ?? [], ...this.fields.get(key)?.under(rest) ?? []];
  }
}

/* The names of one file, with each use of them. */
class Names {
  private readonly source: ts.SourceFile;
  private readonly declared: Declared;
  private readonly uses = new Map<string, ts.Identifier[]>();
  /* The uses of a name that several things have, by which of them is meant; and those of `this`. */
  private readonly meanings = new Map<string, ReadonlyMap<ts.Node | undefined, readonly ts.Identifier[]>>();
  private selves: readonly ts.Expression[] | null = null;
  constructor(source: ts.SourceFile, declared: Declared) {
    this.source = source;
    this.declared = declared;
    usesIn(source).forEach(use => {
      const others = this.uses.get(use.text);
      if (others) others.push(use);
      else this.uses.set(use.text, [use]);
    });
  }
  get all(): readonly string[] { return [...this.uses.keys()]; }
  of(name: string): readonly ts.Identifier[] { return this.uses.get(name) ?? []; }
  private meaningsOf(name: string): ReadonlyMap<ts.Node | undefined, readonly ts.Identifier[]> {
    const before = this.meanings.get(name);
    if (before) return before;
    const found = new Map<ts.Node | undefined, ts.Identifier[]>();
    this.of(name).forEach(use => {
      const meant = declarationOf(name, this.declared, use);
      const others = found.get(meant);
      if (others) others.push(use);
      else found.set(meant, [use]);
    });
    this.meanings.set(name, found);
    return found;
  }
  private get self(): readonly ts.Expression[] {
    if (this.selves) return this.selves;
    const found: ts.Expression[] = [];
    each(this.source, node => { if (node.kind === ts.SyntaxKind.ThisKeyword && ts.isExpression(node)) found.push(node); });
    this.selves = found;
    return found;
  }
  /* The uses of a name that mean what it means where it stands; all of them where that is not asked. */
  meant(name: string, at: ts.Node | undefined): readonly ts.Expression[] {
    if (name === SELF) return this.self;
    const [, another] = this.declared.get(name) ?? [];
    return at && another ? this.meaningsOf(name).get(declarationOf(name, this.declared, at)) ?? [] : this.of(name);
  }
  /* Those of them that may be of what stands under a path of it. */
  private readonly fields = new Map<readonly ts.Expression[], ByField>();
  meantUnder(name: string, at: ts.Node | undefined, path: readonly string[]): readonly ts.Expression[] {
    const all = this.meant(name, at);
    if (!path.length) return all;
    const found = this.fields.get(all) ?? new ByField(all.map(use => ({ use, upTo: use })));
    this.fields.set(all, found);
    return found.under(path);
  }
}

const PASSED_ON: readonly ts.SyntaxKind[] = [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.CommaToken];
const READ_IN = [ts.isForOfStatement, ts.isForInStatement, ts.isTemplateSpan, ts.isTypeOfExpression, ts.isPrefixUnaryExpression, ts.isExpressionStatement, ts.isIfStatement, ts.isWhileStatement, ts.isExportAssignment,
  ts.isJsxExpression, ts.isSwitchStatement, ts.isCaseClause, ts.isComputedPropertyName, ts.isThrowStatement, ts.isDoStatement];
const WORDS: readonly ts.SyntaxKind[] = [ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword, ts.SyntaxKind.NullKeyword];
/* A constant that is written where it stands. */
export const isWord = (node: ts.Expression): boolean => isLiteral(node) || WORDS.includes(node.kind) || (ts.isIdentifier(node) && node.text === 'undefined');
/* Whether an expression is one of the program's own texts or numbers, or a collection of such, as far as its own file says. */
export function isConstant(expression: ts.Expression, declared: Declared, depth = 0): boolean {
  const node = unwrap(expression);
  const again = (part: ts.Expression): boolean => isConstant(part, declared, depth + 1);
  if (isWord(node) || ts.isPrefixUnaryExpression(node)) return true;
  if (depth > DEEPEST) return false;
  if (ts.isTemplateExpression(node)) return node.templateSpans.every(span => again(span.expression));
  if (ts.isBinaryExpression(node)) return !isAssignment(node.operatorToken) && again(node.left) && again(node.right);
  if (ts.isConditionalExpression(node)) return again(node.whenTrue) && again(node.whenFalse);
  if (ts.isSpreadElement(node)) return again(node.expression);
  if (ts.isArrayLiteralExpression(node)) return node.elements.every(again);
  if (ts.isObjectLiteralExpression(node)) return node.properties.every(part => ts.isPropertyAssignment(part) && nameOf(part.name) !== null && again(part.initializer));
  if (ts.isNewExpression(node)) return ts.isIdentifier(node.expression) && COPIES.has(node.expression.text) && (node.arguments ?? []).every(again);
  if (!ts.isIdentifier(node)) return false;
  const given = declarationOf(node.text, declared, node);
  return given !== undefined && ts.isVariableDeclaration(given) && given.initializer !== undefined && Boolean(ts.getCombinedNodeFlags(given) & ts.NodeFlags.Const) && again(given.initializer);
}

const thing = (what: ts.Expression, isAsked = true): Put => (ts.isSpreadElement(what) ? { what: what.expression, isMany: true, isAsked } : { what, isMany: false, isAsked });
const allOf = (what: ts.Expression): Put => ({ what, isMany: true, isAsked: true });
/* `LIST.push(a, ...more)`, `LIST.splice(0, 1, a)`, `MAP.set(key, value)`. */
function putBy(given: readonly ts.Expression[], key: string): readonly Put[] {
  if (SHRINKERS.has(key)) return [];
  if (key === 'set') return given.map((what, at) => thing(what, at === 0));
  const [first, second, ...rest] = given;
  if (key === 'fill') return first ? [thing(first)] : [];
  const isCut = key === 'splice' && !(first && ts.isSpreadElement(first)) && !(second && ts.isSpreadElement(second));
  return (isCut ? rest : given).map(what => thing(what));
}
/* Whether a call changes a collection by nothing but constants that are written there: `LIST.push("c")`, `LIST.pop()`. */
export const putsWords = ({ arguments: given }: ts.CallExpression, key: string): boolean => putBy(given, key).every(({ what }) => isWord(unwrap(what)));
/* `LIST.push.apply(LIST, more)`, `Array.prototype.push.call(LIST, a)`; null for `LIST.push.bind(LIST)`. */
function putThrough([, ...given]: readonly ts.Expression[], how: string | null, key: string): readonly Put[] | null {
  if (how === 'apply') return given[0] ? [allOf(given[0])] : [];
  return how === 'call' ? putBy(given, key) : null;
}
/* `LIST[0] = x`, `MAP[key] = x`, `MAP.a = x`, `counts[key]++`, `delete MAP[key]`; null for one that a loop gives its values. */
function putAt(access: ts.PropertyAccessExpression | ts.ElementAccessExpression, kind: Kind, isPart: boolean): readonly Put[] | null {
  const { parent } = access;
  if (ts.isDeleteExpression(parent)) return [];
  if (ts.isForOfStatement(parent) || ts.isForInStatement(parent)) return null;
  const key = ts.isElementAccessExpression(access) && (kind !== 'list' || isPart) ? [thing(access.argumentExpression)] : [];
  return [...key, ...ts.isBinaryExpression(parent) ? [thing(parent.right, kind !== 'keyed' || isPart)] : []];
}
/* What an object that is written out has under a path; undefined where it has nothing there, null where that is not seen. */
function partAt(expression: ts.Expression, [key, ...rest]: readonly string[]): ts.Expression | null | undefined {
  const node = unwrap(expression);
  if (key === undefined) return node;
  if (!ts.isObjectLiteralExpression(node)) return isWord(node) ? undefined : null;
  if (node.properties.some(part => ts.isSpreadAssignment(part) || (part.name && ts.isComputedPropertyName(part.name)))) return null;
  const found = node.properties.find(({ name }) => nameOf(name) === key);
  if (!found) return undefined;
  if (ts.isShorthandPropertyAssignment(found)) return partAt(found.name, rest);
  return ts.isPropertyAssignment(found) ? partAt(found.initializer, rest) : null;
}
/* The function that a statement stands in. */
function around(node: ts.Node): ts.SignatureDeclaration | null {
  if (ts.isFunctionLike(node)) return node;
  return node.parent ? around(node.parent) : null;
}
/* The name that a function is called by in its file. */
function calledBy(node: ts.SignatureDeclaration): ts.Identifier | null {
  if (ts.isFunctionDeclaration(node)) return node.name ?? null;
  const { parent } = node;
  return ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name) ? parent.name : null;
}

/* What is asked of a file: which kind of collection it is about, and where what is put into it is written down. Without `notes` nothing but constants may be. */
interface How { readonly kind: Kind; readonly notes: Notes | null }
/* What becomes of a value where it stands: whether each use of it is one that is known. */
class Reading {
  private readonly file: FileRead;
  private readonly names: Names;
  /* The names of the file that stand for something of another file of the program. */
  private readonly taken: ReadonlySet<string>;
  private readonly how: How;
  private readonly asked = { deep: new Map<ts.Node, boolean>(), plain: new Map<ts.Node, boolean>(), others: new Map<string, Map<ts.Node, boolean>>() };
  constructor(file: FileRead, { names, taken }: Known, how: How) {
    this.file = file;
    this.names = names;
    this.taken = taken;
    this.how = how;
  }

  private askedAt({ path, isDeep, isPart }: At): Map<ts.Node, boolean> {
    if (!path.length && !isPart) return isDeep ? this.asked.deep : this.asked.plain;
    const key = `${isDeep} ${isPart} ${path.join(' ')}`;
    const found = this.asked.others.get(key) ?? new Map<ts.Node, boolean>();
    this.asked.others.set(key, found);
    return found;
  }
  stays(node: ts.Expression, at: At, depth = 0): boolean {
    const asked = this.askedAt(at);
    const before = asked.get(node);
    if (before !== undefined) return before;
    if (this.how.notes) this.how.notes.looks += 1;
    /* One that is asked about while it is looked at goes round in a circle, and says nothing against it. */
    asked.set(node, true);
    const found = depth <= DEEPEST && this.look(node, at, depth);
    asked.set(node, found);
    return found;
  }
  /* Every use of a name, in all that it holds in, or in the function that has it as a parameter. All are gone through: each may put something in. */
  staysAs(name: string, where: ts.Node | undefined, within: ts.Node | null, at: At, depth = 0): boolean {
    return this.names.meantUnder(name, where, at.path).filter(use => within === null || (use.pos >= within.pos && use.end <= within.end)).map(use => this.stays(use, at, depth + 1)).every(Boolean);
  }
  /* The same of what a pattern takes out of it: `const known = LIST`, `({ names }) => …`, `const { names, ...others } = config`. */
  staysIn(name: ts.BindingName, within: ts.Node | null, at: At, depth = 0): boolean {
    if (ts.isIdentifier(name)) return this.staysAs(name.text, name, within, at, depth);
    const [first, ...rest] = at.path;
    const isList = ts.isArrayBindingPattern(name);
    return name.elements.map(part => {
      if (ts.isOmittedExpression(part)) return true;
      if (part.dotDotDotToken) return this.staysIn(part.name, within, at, depth);
      if (first === undefined) return !at.isDeep || this.staysIn(part.name, within, { ...at, isPart: true }, depth);
      const key = isList ? null : nameOf(part.propertyName ?? part.name);
      return (key !== null && first !== ANY && key !== first) || this.staysIn(part.name, within, { ...at, path: rest }, depth);
    }).every(Boolean);
  }

  private put(puts: readonly Put[] | null): boolean {
    if (!puts || !this.how.notes) return puts !== null && puts.every(({ what }) => isConstant(what, this.file.declared));
    this.how.notes.puts.push(...puts);
    return true;
  }
  /* What stands under the path of each of these is put into it. */
  private putUnder(all: readonly ts.Expression[], { path }: At, isAnew = false): boolean {
    return all.map(given => { const part = partAt(given, path); return part === undefined || (part !== null && this.put([{ ...allOf(part), isAnew }])); }).every(Boolean);
  }

  private look(node: ts.Expression, at: At, depth: number): boolean {
    const { parent } = node;
    const [first, ...rest] = at.path;
    if (isAround(parent)) return this.stays(parent, at, depth);
    if (isGiven(node)) {
      if (ts.isDeleteExpression(parent)) return true;
      return ts.isBinaryExpression(parent) && GIVES.includes(parent.operatorToken.kind) && this.putUnder([parent.right], at, true);
    }
    if (isAccess(parent)) {
      if (parent.expression !== node || first === CALLED) return true;
      if (first === undefined) return this.lookAt(parent, at, depth);
      const key = keyOf(parent);
      return (key !== null && first !== ANY && key !== first) || this.stays(parent, { ...at, path: rest }, depth);
    }
    if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) {
      if (parent.expression === node) return first !== CALLED || this.stays(parent, { ...at, path: rest }, depth);
      return this.isLeft(node, parent, at, depth);
    }
    if (ts.isBinaryExpression(parent)) {
      const { kind } = parent.operatorToken;
      if (kind === ts.SyntaxKind.EqualsToken) return isExport(parent.left) || this.staysAt(parent.left, at, depth);
      return PASSED_ON.includes(kind) ? this.stays(parent, at, depth) : !isAssignment(parent.operatorToken);
    }
    if (ts.isConditionalExpression(parent)) return parent.condition === node || this.stays(parent, at, depth);
    /* Under another name: `const known = LIST`, `(value, list = LIST) => …`. */
    if (ts.isVariableDeclaration(parent)) return this.staysIn(parent.name, null, at, depth);
    if (ts.isParameter(parent)) return this.staysIn(parent.name, parent.parent, at, depth);
    /* A copy shares what is in the parts, and no more. */
    if (ts.isSpreadElement(parent) || (ts.isSpreadAssignment(parent) && first === undefined)) return true;
    return this.isPart(node, at, depth) ?? READ_IN.some(is => is(parent));
  }
  /* An object or a list that has it as a part, and a function that gives it back; null for anything else. */
  private isPart(node: ts.Expression, at: At, depth: number): boolean | null {
    const { parent } = node;
    const under = (key: string): At => ({ ...at, path: [key, ...at.path] });
    if (ts.isPropertyAssignment(parent) || ts.isShorthandPropertyAssignment(parent)) return this.isHeld(parent.parent, under(nameOf(parent.name) ?? ANY), depth);
    if (ts.isArrayLiteralExpression(parent)) return this.isHeld(parent, under(ANY), depth);
    if (ts.isSpreadAssignment(parent)) return this.isHeld(parent.parent, at, depth);
    if (ts.isArrowFunction(parent) && parent.body === node) return this.isGivenBack(parent, at, depth);
    if (!ts.isReturnStatement(parent)) return null;
    const by = around(parent);
    return by === null || this.isGivenBack(by, at, depth);
  }
  private isHeld(literal: ts.Expression, at: At, depth: number): boolean {
    const { parent } = literal;
    if (depth > DEEPEST) return false;
    if (isAround(parent)) return this.isHeld(parent, at, depth + 1);
    if (ts.isExportAssignment(parent)) return true;
    if (ts.isBinaryExpression(parent)) return parent.operatorToken.kind === ts.SyntaxKind.EqualsToken && (isExport(parent.left) || this.staysAt(parent.left, at, depth + 1));
    if (ts.isVariableDeclaration(parent)) return this.staysIn(parent.name, null, at, depth + 1);
    if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) return parent.expression !== literal && this.isLeft(literal, parent, at, depth + 1);
    return this.isPart(literal, at, depth + 1) === true;
  }
  /* What a function gives back goes to whoever calls it. One that a library is to call, `app.get("/names", () => NAMES)`, answers with it. */
  private isGivenBack(by: ts.SignatureDeclaration, at: At, depth: number): boolean {
    const path = [CALLED, ...at.path];
    this.how.notes?.returned.push({ ...at, path, by });
    const name = calledBy(by);
    return name === null || this.staysAs(name.text, name, null, { ...at, path }, depth);
  }
  /* `known = LIST`, `this.names = LIST`, `store.names = LIST`: each use of what it is called there. */
  private staysAt(expression: ts.Expression, at: At, depth: number): boolean {
    const to = unwrap(expression);
    if (isAccess(to)) return this.staysAt(to.expression, { ...at, path: [keyOf(to) ?? ANY, ...at.path] }, depth);
    if (to.kind === ts.SyntaxKind.ThisKeyword) return this.staysAs(SELF, undefined, null, at, depth);
    return ts.isIdentifier(to) && this.staysAs(to.text, to, null, at, depth);
  }

  /* What is done with the collection itself, by one of its parts. */
  private lookAt(access: ts.PropertyAccessExpression | ts.ElementAccessExpression, at: At, depth: number): boolean {
    const [key, up] = [keyOf(access), access.parent];
    const call = ts.isCallExpression(up) && up.expression === access ? up : null;
    if (key !== null && CHANGERS.has(key)) {
      if (call) return this.put(putBy(call.arguments, key));
      const far = isAccess(up) && up.expression === access && ts.isCallExpression(up.parent) && up.parent.expression === up ? up.parent : null;
      return far !== null && this.put(putThrough(far.arguments, keyOf(up), key));
    }
    if (key === null && call) return false;
    /* How many there are is a number, whatever is in it, and `LIST.length = 0` leaves none. */
    if (key === 'length' || key === 'size') return true;
    if (isGiven(access)) return this.put(putAt(access, this.how.kind, at.isPart === true));
    /* A text or a number that is read of it is a value of its own. */
    return !at.isDeep || this.stays(access, { ...at, isPart: true }, depth);
  }
  /* What it is given to: a function of the file's own is looked into, one of another file is written down, and of a library's the name says it. */
  private isLeft(node: ts.Expression, call: ts.CallExpression | ts.NewExpression, at: At, depth: number): boolean {
    const called = unwrap(call.expression);
    const name = ts.isIdentifier(called) ? called.text : keyOf(called) ?? '';
    const given = call.arguments ?? [];
    const index = given.findIndex(argument => argument === node);
    if (ts.isNewExpression(call) && COPIES.has(name)) return true;
    const declaration = ts.isIdentifier(called) ? declarationOf(called.text, this.file.declared, called) : undefined;
    const own = functionOf(declaration);
    if (own) {
      const parameter = own.parameters[index];
      return !parameter || (!parameter.dotDotDotToken && this.staysIn(parameter.name, own, at, depth));
    }
    if (this.isOfProgram(called)) {
      this.how.notes?.passed.push({ ...at, called, index });
      return this.how.notes !== null;
    }
    if (declaration && ts.isClassLike(declaration)) return false;
    return index === 0 ? this.isDoneTo(called, name, given, at) : !CHANGERS.has(name);
  }
  /* What a function of a library does to the first thing that it is given. */
  private isDoneTo(called: ts.Expression, name: string, given: readonly ts.Expression[], at: At): boolean {
    const [, key, value] = given;
    if (JOINERS.has(name)) return this.putUnder(given.slice(1), at);
    if (at.path.length || TAKERS.has(name)) return true;
    if (name === 'defineProperty' && key) return this.put([thing(key), ...value ? [thing(value, false)] : []]);
    /* `Array.prototype.push.call(LIST, x)`. */
    const by = isAccess(called) ? keyOf(unwrap(called.expression)) : null;
    if (by !== null && CHANGERS.has(by)) return this.put(putThrough(given, name, by));
    return !GIVERS.has(name);
  }
  private isOfProgram(called: ts.Expression): boolean {
    const base = isAccess(called) ? unwrap(called.expression) : null;
    return base ? this.isOfProgram(base) : ts.isIdentifier(called) && this.taken.has(called.text);
  }
}

const KINDS: Readonly<Record<string, Kind>> = { Array: 'list', Map: 'keyed', Set: 'list' };
/* What a collection is asked for, by how it is written: `["a"]`, `new Set(names)`; `{ a: 1 }`, `new Map(pairs)`. */
export function kindOf(node: ts.Node | null | undefined): Kind {
  const value = node && ts.isExpression(node) ? unwrap(node) : null;
  if (!value) return null;
  if (ts.isObjectLiteralExpression(value)) return 'keyed';
  if (ts.isNewExpression(value) && ts.isIdentifier(value.expression)) return KINDS[value.expression.text] ?? null;
  return ts.isArrayLiteralExpression(value) ? 'list' : null;
}
/* Whether a collection may have collections in it, whose changes are its own: not where all in it are texts and numbers. */
export function holdsMore(node: ts.Node | null | undefined): boolean {
  if (!node || !ts.isExpression(node)) return true;
  const value = unwrap(node);
  if (ts.isArrayLiteralExpression(value)) return value.elements.some(part => !ts.isLiteralExpression(unwrap(part)) && !ts.isSpreadElement(part));
  return ts.isObjectLiteralExpression(value) && value.properties.some(part => !ts.isPropertyAssignment(part) || !ts.isLiteralExpression(unwrap(part.initializer)));
}

const ofProgramIn = (imports: ReadonlyMap<string, Taken>): (readonly [string, Taken])[] => [...imports].filter(([, { from }]) => from.startsWith('.'));
/* Each file's names are read once for each text that it has had. */
interface Known { readonly names: Names; readonly taken: ReadonlySet<string> }
const known = new WeakMap<ts.SourceFile, Known>();
function readIn({ source, imports, declared }: FileRead): Known {
  const before = known.get(source);
  if (before) return before;
  const found = { names: new Names(source, declared), taken: new Set(ofProgramIn(imports).map(([name]) => name)) };
  known.set(source, found);
  return found;
}
/* The names that a file uses, whether it declares them or not. */
export const namesIn = (file: FileRead): readonly string[] => readIn(file).names.all;
/* What is asked about: a name, what it means where it stands, and in which part of the file. */
export interface Asked extends At { readonly name: string; readonly where?: ts.Node | undefined; readonly within?: ts.Node | null }
/* Whether all that a file does with a collection by one of its names is seen; what it puts into it, and whom it gives it to, is written down in `notes`. */
export function isSeen(file: FileRead, { name, where, within = null, ...at }: Asked, kind: Kind, notes: Notes): boolean {
  return new Reading(file, readIn(file), { kind, notes }).staysAs(name, where, within, at);
}
/* The same for what a parameter is given: `({ names }) => …`. */
export const isSeenIn = (file: FileRead, parameter: ts.BindingName, within: ts.Node, at: At, kind: Kind, notes: Notes): boolean =>
  new Reading(file, readIn(file), { kind, notes }).staysIn(parameter, within, at);

/* Whether a name only says there what the file exports: `module.exports = { allow }`, `exports.allow = allow`. */
function isExported(node: ts.Node): boolean {
  const { parent } = node;
  if (ts.isShorthandPropertyAssignment(parent) || ts.isPropertyAssignment(parent)) return isExported(parent.parent);
  return ts.isExportAssignment(parent) || (ts.isBinaryExpression(parent) && isExport(parent.left));
}
/* Each call of what a name stands for under a path, `allow(x)`, `names.allow(x)`; null where it is handed on instead, so that not every caller is seen. */
export function callsBy(file: FileRead, { name, where, path }: Pick<Asked, 'name' | 'where' | 'path'>): readonly ts.CallExpression[] | null {
  const callOf = (node: ts.Node, [key, ...rest]: readonly string[]): readonly (ts.CallExpression | null)[] => {
    const { parent } = node;
    if (key !== undefined) {
      if (!isAccess(parent) || parent.expression !== node) return isGiven(node) ? [] : [null];
      return keyOf(parent) === key ? callOf(parent, rest) : [];
    }
    if (ts.isCallExpression(parent) && parent.expression === node) return [parent];
    return isExported(node) || ts.isTypeOfExpression(parent) ? [] : [null];
  };
  const found = readIn(file).names.meant(name, where).flatMap(use => callOf(use, path));
  return found.every(call => call !== null) ? found : null;
}

/*
 * The names of a file whose value may change, and what it may change of other files: by a name that it takes from one, by a
 * file that it takes whole (`names.NAMES.add(x)`), or by one that it names where it stands (`require("./names").NAMES`).
 */
export function changesIn(file: FileRead, locals: ReadonlyMap<string, ts.Node>, requiredFrom: (node: ts.Expression) => string | null): Changes {
  const { source, imports } = file;
  const { names } = readIn(file);
  const reading = new Reading(file, readIn(file), { kind: null, notes: null });
  const whole: At = { path: [], isDeep: true };
  const loose = names.all.filter(name => {
    if (!locals.has(name) && !imports.has(name)) return false;
    const at = { path: [], isDeep: holdsMore(locals.get(name)) };
    return !names.of(name).every(use => reading.stays(use, at));
  });
  const elsewhere: Touched[] = [];
  const exported = new Set<string>();
  /* What is done with a file that is taken whole: with one of its names, or with all of it. */
  const touch = (all: ts.Expression, from: string, own?: string): void => {
    const { parent } = all;
    const key = isAccess(parent) && parent.expression === all ? keyOf(parent) : null;
    if (key === null || !isAccess(parent)) { if (!reading.stays(all, whole)) elsewhere.push({ from, name: '*', isGiven: false }); return; }
    if (isGiven(parent) || !reading.stays(parent, whole)) elsewhere.push({ from, name: key, isGiven: isGiven(parent), own });
  };
  ofProgramIn(imports).filter(([, { name }]) => name === '*' || name === WHOLE).forEach(([name, { from }]) => { names.of(name).forEach(use => { touch(use, from, name); }); });
  each(source, node => {
    const from = ts.isCallExpression(node) ? requiredFrom(node) : null;
    if (from?.startsWith('.') && ts.isCallExpression(node) && !ts.isVariableDeclaration(node.parent)) touch(node, from);
    const name = exportNamed(node);
    if (name !== null && isAccess(node) && !isGiven(node) && !reading.stays(node, whole)) exported.add(name);
  });
  return { loose: new Set(loose), exported, elsewhere };
}
