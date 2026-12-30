/*
 * Values that a test has settled, written as what they then are.
 *
 * After `if (!SORTS.includes(sort)) return …`, `sort` is one of the program's own texts, and after `/^[a-z0-9]+$/.test(id)` it
 * is letters and digits, which no statement, shell, path or page misreads. There a constant stands for it, so that nothing is
 * followed past the test, while what comes before it, or takes another value, is followed as ever. What does not prove it is
 * left alone: a pattern that is open at an end, a list that the program changes, a test whose answer is not acted on.
 */
import ts from 'typescript';
import { addressed, asked, calledOn, isOwnWord, isWhole } from './uranus-ts-address.ts';
import { OURS, SITE } from './uranus-ts-candidates.ts';
import { isNothing, isThrown, leaves } from './uranus-ts-inline.ts';
import { Lists, oneByOne, type Fixed, type Whose } from './uranus-ts-lists.ts';
import { givenTo, type Module, type Modules } from './uranus-ts-modules.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { chainOf, declarationOf, each, edited, isLiteral, isUse, type Edit } from './uranus-ts-text.ts';

export interface Mark { readonly path: string; readonly name: string; readonly from: number; readonly to: number }
/* Uses that a settled value is not settled for: a directory, for one that may be `..`; a command, for one that may begin with `-`; anything but a redirect, for a local address;
 * whatever is not an address, for one whose site is known; whatever is not handed on, for one that is known to be a text and no more. */
type Except = 'directory' | 'command' | 'elsewhere' | 'site' | 'text';
/* What is known of a value: the text that stands for it, since where, and what it may still do. */
interface Known { readonly value: string; readonly text: string; readonly except: readonly Except[]; readonly since?: number; readonly part?: 'slash' | 'single' | 'forward' }

const argument = (node: ts.Expression, at = 0): ts.Expression | undefined => (ts.isCallExpression(node) ? node.arguments[at] : undefined);
const isAssignment = (node: ts.Node): node is ts.BinaryExpression => ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment;

/* ---- Whose a list is, and what the tests of a program say of it --------------------------------- */

/* Of a block, how many tests are looked at for what is put into a list after them. */
const MOST_TESTS = 100;
/* Of the files that are gone through together: their lists, and the tests of each block that end it, `if (!KINDS.includes(kind)) return …`. */
interface Judged { readonly lists: Lists; readonly ends: Map<ts.Node, readonly Test[]> }
const judged = new WeakMap<Modules, Judged>();
function judgedOf(modules: Modules): Judged {
  const before = judged.get(modules);
  if (before) return before;
  const lists = new Lists(modules, {
    at: (node, module) => foundAt(node, module, modules),
    where: (condition, name, module) => whoseBy(knownWhen(condition, true, module, modules, 1), name)
  });
  const found: Judged = { lists, ends: new Map() };
  judged.set(modules, found);
  return found;
}
const fixedOf = (expression: ts.Expression, module: Module, modules: Modules, isTest = false): Fixed | null => judgedOf(modules).lists.fixedOf(expression, module, isTest);
export const isOurs = (expression: ts.Expression, module: Module, modules: Modules): boolean => judgedOf(modules).lists.isOurs(expression, module);
/* Whose a value is by what a test has found: where a constant stands for it, it is as good as one; of any other it is known that a caller had no say in it. */
function whoseBy(all: readonly Known[], name: string): Whose | null {
  const found = all.find(({ value, part, except }) => value === name && !part && !except.includes('text'));
  if (!found) return null;
  return found.except.length || found.text === claimed(name) ? 'ours' : 'fixed';
}
/* The same of a value where it stands, by the tests around it and before it: `if (!KINDS.includes(name)) return …; NAMES.push(name);`. */
function foundAt(node: ts.Expression, module: Module, modules: Modules): Whose | null {
  const name = chainOf(node)?.text;
  if (name === undefined) return null;
  const [root = ''] = /^[\w$]+/.exec(name) ?? [];
  const isStill = (from: number): boolean => !within(indexOf(module.source).given.get(root), from, node.pos).length;
  const foundFrom = (one: ts.Node): Whose | null => {
    const { parent } = one;
    if (!parent || ts.isFunctionLike(one)) return null;
    const known = testsOf(one, module, modules).filter(({ condition, from }) => condition.getText().includes(name) && from <= node.pos && isStill(from));
    return whoseBy(known.flatMap(({ condition, isMet }) => knownWhen(condition, isMet, module, modules)), name) ?? foundFrom(parent);
  };
  return foundFrom(node);
}
/* A test, whether it is met or not where something stands, and since where. */
interface Test { readonly condition: ts.Expression; readonly isMet: boolean; readonly from: number }
/* The test that a part of the program stands under, and those before it in its block that end it. */
function testsOf(one: ts.Node, module: Module, modules: Modules): readonly Test[] {
  const { parent } = one;
  const under = (condition: ts.Expression, isMet: boolean): readonly Test[] => [{ condition, isMet, from: condition.end }];
  if (ts.isIfStatement(parent) && one !== parent.expression) return under(parent.expression, one === parent.thenStatement);
  if (ts.isConditionalExpression(parent) && one !== parent.condition) return under(parent.condition, one === parent.whenTrue);
  if (ts.isBinaryExpression(parent) && one === parent.right && (parent.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || parent.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
    return under(parent.left, parent.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken);
  }
  if (!ts.isBlock(parent) && !ts.isSourceFile(parent) && !ts.isCaseOrDefaultClause(parent)) return [];
  const { ends } = judgedOf(modules);
  const found = ends.get(parent) ?? parent.statements.flatMap(statement =>
    (ts.isIfStatement(statement) && !statement.elseStatement && isLast(statement.thenStatement, module, modules) ? [{ condition: statement.expression, isMet: false, from: statement.end }] : []));
  ends.set(parent, found);
  return found.slice(0, MOST_TESTS);
}

/* ---- Patterns ------------------------------------------------------------------------ */

/* The inside of a class or a sign that is a letter, a digit, `_`, `-` or a dot: `[a-z0-9_-]`, `\w`, `\.`; not `.`, `\s` or `[^/]`. */
const SAFE_UNIT = String.raw`(?:\[(?:[\w.-]|\\[wd.-])+\]|\\[wd.-]|[\w-])`;
const REPEAT = String.raw`(?:[+*?]|\{\d+(?:,\d*)?\})?`;
const SAFE_GROUP = String.raw`\((?:\?:)?(?:${SAFE_UNIT}${REPEAT}|\|)+\)`;
/* `/^[a-z0-9-]+$/i`, `/^\w+\.pdf$/`: the whole value, of such signs alone; not with `m`, for which `$` is the end of a line. */
const SAFE_PATTERN = new RegExp(String.raw`^/\^(?:${SAFE_UNIT}${REPEAT}|${SAFE_GROUP}${REPEAT})+\$/[gisuy]*$`);
/* A longer pattern is left to be confirmed, and so is what a file tests after so many tests. */
const LONGEST_PATTERN = 200;
const MOST_PROOFS = 1000;
const LONGEST_ROW = 800;
function patternOf(expression: ts.Expression, module: Module, modules: Modules): string | null {
  const node = unwrap(expression);
  const place = ts.isRegularExpressionLiteral(node) ? { node } : modules.named(module, node);
  return place && ts.isRegularExpressionLiteral(place.node) && place.node.text.length <= LONGEST_PATTERN ? place.node.text : null;
}
/* A pattern with a dot in a class, or that may begin with one, may be met by `..`; one with a `-` in a class, or at its beginning, by `-rf`. */
const mayClimb = (pattern: string): boolean => /\[[^\]]*\.[^\]]*\]/.test(pattern) || /^\/\^\\\./.test(pattern) || /\\\.[+*{]/.test(pattern);
const mayBeOption = (pattern: string): boolean => /^\/\^[(?:]*(?:\\?-|\[[^\]]*-\]|\[\\?-)/.test(pattern.replace(/[A-Za-z0-9]-[A-Za-z0-9]/g, 'a'));
/* `/^\/(?![\/\\])/`: an address of this site, that begins with one slash and no other. */
const isLocalPattern = (pattern: string): boolean => (/^\/\^\\?\/\(\?!/.test(pattern) && /\(\?![^)]*\/[^)]*\\\\[^)]*\)/.test(pattern)) || LOCAL_PATTERN.test(pattern);
/* `/^(?:\/[a-z0-9-]+)+$/`, `/^\/[\w-]+(?:\/[\w-]+)*$/`: each slash has a sign after it, so that no two come together. */
const LOCAL_PATTERN = new RegExp(String.raw`^/\^(?:\((?:\?:)?\\/${SAFE_UNIT}\+\)[+]|\\/${SAFE_UNIT}\+(?:\((?:\?:)?\\/${SAFE_UNIT}\+\)[+*?]?)?)\$/[gisuy]*$`);

/* ---- What a test proves ----------------------------------------------------------------- */

const siteOf = (part: ts.Expression | undefined, module: Module): Known[] => addressed(part, module).map(value => ({ value, text: '\'https://known.example/\'', except: ['site'] }));
/* What stands for letters and digits, and for a value that is empty or was not given. */
const [SIGNS, NOTHING] = ['\'a\'', '\'\''];
/* A value of which less is known than that it is a constant: still what it was for whoever wants a proof. */
const claimed = (value: string, as = OURS): string => `(${value} as ${as})`;
/* What is asked about in another form that says as much of it: `name.trim()`, `Number(size)`; not `parseInt(size, 10)`, which reads what `size` begins with. */
function plainly(value: ts.Expression): ts.Expression {
  const node = unwrap(value);
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.PlusToken) return node.operand;
  if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'Number') return node.arguments[0] ?? node;
  return calledOn(node, 'trim', 'trimStart', 'trimEnd') ?? node;
}
/* A list is asked by its name, `KNOWN.has(name)`, `config.known.includes(name)`. A name of one or two letters is a store more often, `db.has(id)`. */
const LISTS = /^[a-z]\w{2,}$/i;
function isTaken(collection: ts.Expression, module: Module, modules: Modules): boolean {
  const node = unwrap(collection);
  const name = ts.isPropertyAccessExpression(node) ? node.name : node;
  return ts.isIdentifier(name) && LISTS.test(name.text) && isOurs(node, module, modules);
}
/* The record that a list is a field of, where a name stands for it: `client` of `client.addresses`. */
function recordOf(collection: ts.Expression, module: Module): string | null {
  const node = unwrap(collection);
  const base = ts.isPropertyAccessExpression(node) ? node.expression : null;
  const declared = base && ts.isIdentifier(base) ? declarationOf(base.text, module.declared, base) : undefined;
  return base && ts.isIdentifier(base) && declared && (ts.isBindingElement(declared) || (ts.isVariableDeclaration(declared) && declared.initializer)) ? base.text : null;
}
/* What is known of each thing in a list, said of the list: `['a']` for one of texts. */
function eachOf(name: string, one: Known, list: ts.Expression): Known[] {
  const node = unwrap(list);
  const saidOf = (value: string | null, text: string): Known[] => (value === null ? [] : [{ ...one, value, text: one.text === claimed(name) ? claimed(value) : text }]);
  return ts.isArrayLiteralExpression(node) ? node.elements.flatMap(item => saidOf(asked(item), one.text)) : saidOf(asked(node), `[${one.text}]`);
}
const both = (a:readonly Known[], b: readonly Known[]): Known[] => a.flatMap(one => {
  const other = b.find(({ value, part }) => value === one.value && !part);
  const claim = claimed(one.value);
  return other && !one.part ? [{ ...one, text: other.text === claim ? claim : one.text, except: [...one.except, ...other.except] }] : [];
});
/* One of the three that make an address local: it begins with `/`, with no second one, and with no `\`, which a browser takes for one. */
function partOf(value: string | null, isFirst: boolean, sign: string, isSo: boolean): Known[] {
  const what = isFirst === isSo ? ([[true, '/', 'slash'], [false, '/', 'single'], [false, '\\', 'forward']] as const).find(([first, one]) => first === isFirst && one === sign)?.[2] : undefined;
  return value !== null && what ? [{ value, text: '\'/\'', except: ['elsewhere'], part: what }] : [];
}
/* `LIST.indexOf(x) === -1`, `LIST.indexOf(x) >= 0`: whether the value is in the list where the comparison holds. */
const IN_LIST: Readonly<Record<string, boolean>> = { '===-1': false, '==-1': false, '<0': false, '!==-1': true, '!=-1': true, '>=0': true, '>-1': true };

/* What is known where a condition is met, or where it is not. */
function knownWhen(expression: ts.Expression, isMet: boolean, module: Module, modules: Modules, depth = 0): Known[] {
  const node = unwrap(expression);
  const again = (one: ts.Expression, met: boolean): Known[] => knownWhen(one, met, module, modules, depth);
  /* `isAsked`: by `.has(`, `.includes(` or `in`, which says that it is a list of what is known. */
  const member = (value: ts.Expression | undefined, collection: ts.Expression | null | undefined, isAsked = false): Known[] => {
    const name = value ? asked(plainly(value)) : null;
    const sites = siteOf(value, module);
    if (!collection || (name === null && !sites.length)) return [];
    const fixed = fixedOf(collection, module, modules, true);
    if (!fixed && !(isAsked && isTaken(collection, module, modules))) return [];
    const found: Known[] = [...name ? [{ value: name, text: fixed?.key ?? '', except: [] }] : [], ...sites];
    if (fixed) return found;
    /* The list is ours only as far as the record is that it belongs to: `client.name` after `client.addresses.includes(to)`. */
    const record = recordOf(collection, module);
    return [...found, ...record === null ? [] : [{ value: record, text: '', except: [] }]].map(one => ({ ...one, text: claimed(one.value) }));
  };
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) return again(node.operand, !isMet);
  const chain = chainOf(node);
  if (chain) {
    /* `const isKnown = NAMES.has(name); if (!isKnown) return …`. */
    const given = ts.isIdentifier(node) && depth === 0 ? givenTo(node.text, module, node) : null;
    const meant = given ? knownWhen(given, isMet, module, modules, 1).map(known => ({ ...known, since: given.end })) : [];
    /* `if (sort && !SORTS.includes(sort)) return …`. */
    return isMet ? meant : [...meant, { value: chain.text, text: NOTHING, except: [] }];
  }
  if (ts.isBinaryExpression(node)) {
    const { left, right, operatorToken } = node;
    const { kind } = operatorToken;
    if (kind === ts.SyntaxKind.AmpersandAmpersandToken || kind === ts.SyntaxKind.BarBarToken) {
      const [a, b] = [again(left, isMet), again(right, isMet)];
      return (kind === ts.SyntaxKind.AmpersandAmpersandToken) === isMet ? [...a, ...b] : both(a, b);
    }
    if (kind === ts.SyntaxKind.InKeyword) return isMet ? member(left, right, true) : [];
    const [value, other] = [unwrap(left), unwrap(right)];
    const list = calledOn(value, 'indexOf');
    if (list) return IN_LIST[`${operatorToken.getText()}${other.getText()}`] === isMet ? member(argument(value), list, true) : [];
    const isEqual = kind === ts.SyntaxKind.EqualsEqualsEqualsToken || kind === ts.SyntaxKind.EqualsEqualsToken;
    if (!isEqual && kind !== ts.SyntaxKind.ExclamationEqualsEqualsToken && kind !== ts.SyntaxKind.ExclamationEqualsToken) return [];
    if (other.kind === ts.SyntaxKind.TrueKeyword || other.kind === ts.SyntaxKind.FalseKeyword) return again(value, (other.kind === ts.SyntaxKind.TrueKeyword) === (isEqual === isMet));
    /* `url.origin === SITE`, `typeof name === "string"`. */
    const site = isEqual === isMet ? [[value, other], [other, value]].flatMap(([one, own]) => (one && own && isOwnWord(own, module, modules) ? siteOf(one, module) : [])) : [];
    if (site.length) return site;
    const isMissing = isNothing(other) || (ts.isTypeOfExpression(value) && isLiteral(other) && other.text === 'undefined');
    if (isMissing) {
      const name = asked(ts.isTypeOfExpression(value) ? value.expression : value);
      return name && isEqual === isMet ? [{ value: name, text: NOTHING, except: [] }] : [];
    }
    if (!isLiteral(other)) return [];
    if (ts.isTypeOfExpression(value)) {
      const name = asked(value.expression);
      return name && other.text === 'string' && isEqual === isMet ? [{ value: name, text: `String(${name})`, except: ['text'] }] : [];
    }
    /* `to[0] === "/"`, `to[1] !== "/"` of an address; and `value === "all"`. */
    const sign = ts.isElementAccessExpression(value) && (value.argumentExpression.getText() === '0' || value.argumentExpression.getText() === '1') ? value : null;
    if (sign) return partOf(asked(sign.expression), sign.argumentExpression.getText() === '0', other.text, isEqual === isMet);
    const name = asked(value);
    return name && isEqual === isMet ? [{ value: name, text: other.getText(), except: [] }] : [];
  }
  if (!ts.isCallExpression(node)) return [];
  const [first] = node.arguments;
  const subject = calledOn(node, 'startsWith', 'includes');
  if (subject && first && ts.isStringLiteralLike(first) && ['/', '//', '\\', '/\\'].includes(first.text)) return partOf(asked(subject), first.text === '/', first.text.slice(-1), isMet);
  /* `names.every(name => NAMES.has(name))`, and `names.some(name => !NAMES.has(name))` where that is not so: of each in the list. */
  const [some, every, ending] = [calledOn(node, 'some'), calledOn(node, 'every'), calledOn(node, 'endsWith')];
  const given = some ?? every ? oneByOne(first) : null;
  const list = isMet ? every : some;
  if (list && given) return knownWhen(given.body, isMet, module, modules, 1).filter(one => one.value === given.name && !one.part && !one.except.includes('text')).flatMap(one => eachOf(given.name, one, list));
  if (!isMet) return [];
  /* `SITES.some(site => url.host === site)`; `url.hostname.endsWith(".example.com")`. */
  const searched = some ?? calledOn(node, 'find');
  const each = searched && oneByOne(first);
  if (searched && each && ts.isBinaryExpression(each.body) && each.body.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken) {
    /* `site`, and `table.name` of a list of records: that such a list is the program's says nothing of what is in each. */
    const isOfIt = (side: ts.Expression): boolean => { const name = asked(side); return name === each.name || name?.startsWith(`${each.name}.`) === true; };
    const sides = [unwrap(each.body.left), unwrap(each.body.right)];
    const own = sides.find(isOfIt);
    return own ? member(sides.find(side => !isOfIt(side)), searched, asked(own) === each.name) : [];
  }
  if (ending) return first && ts.isStringLiteralLike(first) && /^\.[\w-]+\.\w/.test(first.text) ? siteOf(ending, module) : [];
  const [tested, matched] = [calledOn(node, 'test'), calledOn(node, 'match')];
  if (tested || (matched && first)) {
    const [name, said] = [asked(tested ? first : matched ?? undefined), patternOf(tested ?? first ?? node, module, modules)];
    if (!name || said === null) return [];
    if (isLocalPattern(said)) return [{ value: name, text: '\'/\'', except: ['elsewhere'] }];
    return SAFE_PATTERN.test(said) ? [{ value: name, text: SIGNS, except: [...mayClimb(said) ? ['directory' as const] : [], ...mayBeOption(said) ? ['command' as const] : []] }] : [];
  }
  const collection = calledOn(node, 'has', 'includes', 'hasOwnProperty');
  if (collection) {
    const keys = calledOn(unwrap(collection), 'keys');
    return member(first, keys?.getText() === 'Object' ? argument(unwrap(collection)) : collection, true);
  }
  const isOwnKey = calledOn(node, 'hasOwn')?.getText() === 'Object' || calledOn(node, 'call')?.getText().endsWith('hasOwnProperty') === true;
  return isOwnKey ? member(node.arguments[1], first, true) : [];
}
function settled(all: readonly Known[]): Known[] {
  const parts = new Map<string, Set<string>>();
  all.forEach(({ value, part }) => { if (part) parts.set(value, (parts.get(value) ?? new Set()).add(part)); });
  const local = [...parts].flatMap(([value, found]): Known[] => (found.size === 3 ? [{ value, text: '\'/\'', except: ['elsewhere'] }] : []));
  return [...all.filter(one => !one.part), ...local];
}

/* ---- What stands there then ----------------------------------------------------------------- */

const DIRECTORY = /^(?:path|fs|fsp|sendFile|download|createReadStream|createWriteStream|readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|open|openSync)$/;
const COMMAND = /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|execa|\$)$/;
/* Where a file reads each name and each chain of fields, gives a name a value, and works with directories and commands, in the order of the text. */
interface Index { readonly uses: Map<string, ts.Node[]>; readonly given: Map<string, ts.Node[]>; readonly directory: ts.Node[]; readonly command: ts.Node[] }
const indexes = new WeakMap<ts.SourceFile, Index>();
function indexOf(source: ts.SourceFile): Index {
  const before = indexes.get(source);
  if (before) return before;
  const index: Index = { uses: new Map(), given: new Map(), directory: [], command: [] };
  indexes.set(source, index);
  const put = (map: Map<string, ts.Node[]>, name: string | undefined, node: ts.Node): void => {
    if (name === undefined) return;
    const list = map.get(name);
    if (list) list.push(node);
    else map.set(name, [node]);
  };
  each(source, node => {
    /* `sort = …`, `filter.sort = …`, `({ sort } = options)`, `for (sort of sorts)`. */
    const left = isAssignment(node) ? node.left : (ts.isForOfStatement(node) || ts.isForInStatement(node)) && ts.isExpression(node.initializer) ? node.initializer : null;
    const root = left && chainOf(left)?.root;
    if (root !== undefined && root !== null) put(index.given, root, node);
    else if (left) each(left, one => { if (ts.isIdentifier(one)) put(index.given, one.text, node); });
    if ((ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node)) && ts.isIdentifier(node.name)) put(index.given, node.name.text, node);
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) put(index.uses, chainOf(node)?.text, node);
    if (!ts.isIdentifier(node)) return;
    if (isUse(node)) put(index.uses, node.text, node);
    if (DIRECTORY.test(node.text)) index.directory.push(node);
    if (COMMAND.test(node.text)) index.command.push(node);
  });
  /* A name can be given a value within what gives it another. */
  index.given.forEach(list => { list.sort((a, b) => a.end - b.end); });
  return index;
}
/* Those of a list, in the order of their ends, that end in a range. */
function within(list: readonly ts.Node[] | undefined, from: number, to: number): readonly ts.Node[] {
  if (!list) return [];
  const first = (at: number): number => {
    let [low, high] = [0, list.length];
    while (low < high) {
      const middle = Math.floor((low + high) / 2);
      if ((list[middle]?.end ?? 0) <= at) low = middle + 1;
      else high = middle;
    }
    return low;
  };
  return list.slice(first(from), first(to));
}
/* The text that a sum or a template ends with: `" out.png"` of `"convert " + name + " out.png"`. */
function endOf(expression: ts.Expression): string {
  const node = unwrap(expression);
  if (ts.isBinaryExpression(node)) return endOf(node.right);
  if (ts.isTemplateExpression(node)) return node.templateSpans.at(-1)?.literal.text ?? '';
  return isLiteral(node) ? node.text : '';
}
/* The text right before a value, in a template or in a sum. */
function textBefore(node: ts.Node): string {
  const { parent } = node;
  if (ts.isTemplateSpan(parent)) {
    const { head, templateSpans } = parent.parent;
    return (templateSpans[templateSpans.indexOf(parent) - 1]?.literal ?? head).text;
  }
  return ts.isBinaryExpression(parent) && parent.right === node && parent.operatorToken.kind === ts.SyntaxKind.PlusToken ? endOf(parent.left) : '';
}
/* Whether a value stands inside a word of a line, where it is no option of a command whatever it begins with: `/srv/${name}.png`; not `rm ${name}`. */
const isInWord = (node: ts.Node): boolean => /[^\s"'`(;&|]$/.test(textBefore(node));
/* Whether a value is decoded there: `Buffer.from(id, "base64url")`. The bytes that letters and digits stand for may be any. */
const isDecoded = ({ parent }: ts.Node): boolean => {
  const called = ts.isCallExpression(parent) ? chainOf(parent.expression)?.text : undefined;
  return called === 'atob' || (called === 'Buffer.from' && ts.isCallExpression(parent) && parent.arguments.length > 1);
};
const isRedirected = (node: ts.Node): boolean => {
  let one = node;
  while (ts.isExpression(one.parent) && !ts.isCallExpression(one.parent)) one = one.parent;
  return ts.isCallExpression(one.parent) && calledOn(one.parent, 'redirect') !== null && one.parent.expression !== one;
};
/* Whether a value can only be one of the program's own texts: `SORTS[key] ?? 'name'`. */
function isOwn(expression: ts.Expression, module: Module, modules: Modules): boolean {
  const node = unwrap(expression);
  if (isLiteral(node)) return true;
  if (ts.isBinaryExpression(node)) return [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(node.operatorToken.kind) && isOwn(node.left, module, modules) && isOwn(node.right, module, modules);
  if (ts.isConditionalExpression(node)) return isOwn(node.whenTrue, module, modules) && isOwn(node.whenFalse, module, modules);
  /* `ORDERS.newest`, and `ids.map(() => "?").join(", ")`. */
  if (ts.isPropertyAccessExpression(node)) return fixedOf(node.expression, module, modules)?.isPlain === true;
  const joined = calledOn(node, 'join');
  if (joined) return harmless(unwrap(joined)) !== null;
  const collection =ts.isElementAccessExpression(node) ? node.expression : calledOn(node, 'get');
  return collection !== null && fixedOf(collection, module, modules)?.isPlain === true;
}
const REMOVES = /\b(?:rm|rmdir|readdir|opendir|cp|rename)(?:Sync)?\s*\(/;
/* Whether a value is given to something else there, by itself or in an object: `find({ name })`, `load(name)`, `isText ? name : ""`; not `name.length`. */
function isHandedOn(node: ts.Node): boolean {
  let one = node;
  while (ts.isShorthandPropertyAssignment(one.parent) || ts.isObjectLiteralExpression(one.parent) || ts.isParenthesizedExpression(one.parent) || (ts.isPropertyAssignment(one.parent) && one.parent.initializer === one) ||
    (ts.isConditionalExpression(one.parent) && one.parent.condition !== one)) one = one.parent;
  if (one !== node && ((ts.isVariableDeclaration(one.parent) && ts.isConditionalExpression(one)) || ts.isReturnStatement(one.parent))) return true;
  return ts.isCallExpression(one.parent) && one.parent.expression !== one && !(ts.isIdentifier(one.parent.expression) && one.parent.expression.text === 'String');
}
/* `Number(id)`, `Number.parseInt(id, 10) || 0`. */
function isNumber(expression: ts.Expression): boolean {
  const node = unwrap(expression);
  if (ts.isNumericLiteral(node)) return true;
  if (ts.isBinaryExpression(node)) return [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(node.operatorToken.kind) && isNumber(node.left) && isNumber(node.right);
  return ts.isCallExpression(node) && /^(?:Number|parseInt|parseFloat|Number\.parseInt|Number\.parseFloat|Math\.(?:trunc|round|floor|ceil|abs))$/.test(chainOf(node.expression)?.text ?? '');
}
/* What holds nothing of a caller's whatever it is made of: `ids.map((_, at) => `$${at}`)`, a name that is encoded behind the one `/` of an address, and a state for a page's script without its `<`. */
function harmless(node: ts.Node): { readonly node: ts.Node; readonly text: string } | null {
  if (ts.isTemplateExpression(node)) {
    const [first] = node.templateSpans;
    return node.head.text === '/' && first && chainOf(unwrap(first.expression))  === null && isEncoded(first.expression) ? { node: first.expression, text: '\'a\'' } : null;
  }
  if (ts.isNewExpression(node)) {
    const [to, base] = node.arguments ?? [];
    return to && base && isEncoded(to) && chainOf(node.expression)?.text === 'URL' ? { node: to, text: '\'a\'' } : null;
  }
  if (!ts.isCallExpression(node)) return null;
  const listed = calledOn(node, 'map');
  const given = listed && oneByOne(node.arguments[0]);
  /* `ids.map(Number)`, `ids.map(id => Number(id) || 0)`. */
  if (listed && (chainOf(node.arguments[0] ?? node)?.text === 'Number' || (given && isNumber(given.body)))) return { node, text: '[1]' };
  if (given && !ts.isIdentifier(given.body)) {
    const [names, root]: [Set<string>, string | undefined] = [new Set(), chainOf(listed)?.root];
    each(given.body, one => { if (ts.isIdentifier(one)) names.add(one.text); if (ts.isCallExpression(one)) names.add(given.name); });
    if (root !== undefined && !names.has(given.name) && !names.has(root)) return { node, text: '[\'a\']' };
  }
  const written = calledOn(node, 'replace', 'replaceAll');
  const [what, by] = node.arguments;
  const state = written && unwrap(written);
  return state && what && by && ts.isCallExpression(state) && chainOf(state.expression)?.text === 'JSON.stringify' && /^(?:\/<\/g|\/\[[^\]]*<[^\]]*\]\/g|['"]<['"])$/.test(what.getText()) && /^['"]\\\\u003c['"]$/i.test(by.getText())
    ? { node, text: '\'{}\'' } : null;
}
const isEncoded = (expression: ts.Expression): boolean => {
  const node = unwrap(expression);
  return ts.isCallExpression(node) && chainOf(node.expression)?.text === 'encodeURIComponent';
};

/* ---- What a test leads to ------------------------------------------------------------------------ */

/* What a statement does last. */
const lastOf = (statement: ts.Statement | undefined): ts.Expression | null => {
  if (!statement) return null;
  if (ts.isBlock(statement)) return lastOf(statement.statements.at(-1));
  return ts.isExpressionStatement(statement) ? unwrap(statement.expression) : null;
};
/* What a framework ends a request with, by a throw of its own. */
const THROWERS: ReadonlyMap<string, RegExp> = new Map([['next/navigation', /^(?:forbidden|notFound|permanentRedirect|redirect|unauthorized)$/], ['@sveltejs/kit', /^(?:error|redirect)$/]]);
/* Whether a statement always ends what it stands in, by itself or by a function that does nothing else: `refuse(name)`, whose last word is a `throw`. */
function isLast(statement: ts.Statement, module: Module, modules: Modules): boolean {
  if (leaves(statement, true)) return true;
  const call = lastOf(statement);
  if (!call || !ts.isCallExpression(call)) return false;
  const taken = ts.isIdentifier(call.expression) ? module.imports.get(call.expression.text) : undefined;
  if (taken && THROWERS.get(taken.from)?.test(taken.name)) return true;
  const own = modules.named(module, call.expression)?.node;
  if (!own || !(ts.isFunctionDeclaration(own) || ts.isFunctionExpression(own) || ts.isArrowFunction(own)) || !own.body || !ts.isBlock(own.body) || own.modifiers?.length) return false;
  const last = own.body.statements.at(-1);
  let isEnded = last !== undefined && isThrown(last);
  each(own.body, node => { if (ts.isReturnStatement(node)) isEnded = false; });
  return isEnded;
}
/* The value that a statement gives one of the program's own texts last: `sort` of `sort = "name"` and of `{ sort = SORTS[0]; }`. */
function resetBy(statement: ts.Statement, module: Module, modules: Modules): string | null {
  const node = lastOf(statement);
  if (!node || !ts.isBinaryExpression(node) || node.operatorToken.kind !== ts.SyntaxKind.EqualsToken) return null;
  /* `sort = FIRST`, a constant of the file's or of another's. */
  const named = ts.isIdentifier(node.right) ? modules.named(module, node.right)?.node : undefined;
  const given = named && ts.isExpression(named) ? named : node.right;
  return isOwn(given, module, modules) ? chainOf(node.left)?.text ?? null : null;
}

export function settledIn(module: Module, modules: Modules): { readonly text: string; readonly marks: readonly Mark[] } {
  const { source, path } = module;
  const [edits, texts, marks]: [Edit[], Edit[], Mark[]] = [[], [], []];
  const lineAt = (at: number): number => source.getLineAndCharacterOfPosition(at).line + 1;
  const index = indexOf(source);
  const removes = REMOVES.test(source.text);
  /* What stands for a value in one place. Of an address of the site no more is said than that it is one: it is one to go to, and proves nothing in a shell. */
  const placed = (node: ts.Node, value: string, text: string, isSite: boolean): string => {
    const said = isSite ? claimed(value, SITE) : text;
    if (ts.isShorthandPropertyAssignment(node.parent)) return `${value}: ${said}`;
    /* A line that begins with `(` goes on with the one before it, where that has no `;`. */
    let first = node;
    while (first.parent.getStart(source) === node.getStart(source) && !ts.isStatement(first)) first = first.parent;
    return ts.isExpressionStatement(first) && said.startsWith('(') ? `void ${said}` : said;
  };
  /* Whether what is known of a value holds for one use of it. */
  const isSettled = (node: ts.Node, { text, except }: Known, isCommand: boolean): boolean => {
    if (except.includes('elsewhere') && !isRedirected(node)) return false;
    if (except.includes('site') && !isWhole(node)) return false;
    if (except.includes('text') && !isHandedOn(node)) return false;
    return (!isCommand || isInWord(node)) && !(text === SIGNS && isDecoded(node));
  };
  /* Where each value was settled last: a test within that has nothing to add. */
  const done = new Map<string, readonly [number, number]>();
  let proofs = 0;
  const settle = (all: readonly Known[], first: ts.Node | undefined, last: ts.Node | undefined): void => {
    if (!first || !last || !all.length) return;
    const [from, to] = [first.getStart(source), last.end];
    settled(all).forEach(known => {
      const { value, text, except, since } = known;
      const [root = ''] = /^[\w$]+/.exec(value) ?? [];
      const key = `${value} ${[...except].sort().join()}`;
      const [start, end] = done.get(key) ?? [to, from];
      if (proofs >= MOST_PROOFS || (from >= start && to <= end)) return;
      if (within(index.given.get(root), since ?? from, to).length) return;
      if (except.includes('directory') && within(index.directory, from, to).length) return;
      const isCommand = except.includes('command') && within(index.command, from, to).length > 0;
      const uses = within(index.uses.get(value), from, to).filter(node => isSettled(node, known, isCommand));
      if (!uses.length) return;
      proofs += 1;
      done.set(key, [from, to]);
      /* Of two that stand in one place the first is made, and one that is known to be a text may be known better. */
      (except.includes('text') ? texts : edits).push(...uses.map(node => ({ from: node.getStart(source), to: node.end, text: placed(node, value, text, except.includes('site')) })));
      if (!except.length && root === value) marks.push({ path, name: value, from: lineAt(from), to: lineAt(to) });
    });
  };
  /* A name is one of the program's own texts for as long as nothing gives it another value, or is another thing of that name. */
  const mark = ({ name, end }: ts.VariableDeclaration, around: ts.Node): void => {
    if (ts.isIdentifier(name) && !within(index.given.get(name.text), end, around.end).length) marks.push({ path, name: name.text, from: lineAt(name.getStart(source)), to: lineAt(around.end) });
  };
  each(source, node => {
    if (ts.isIfStatement(node)) {
      const { expression, thenStatement, elseStatement, parent } = node;
      settle(knownWhen(expression, true, module, modules), thenStatement, thenStatement);
      const rest = ts.isBlock(parent) || ts.isSourceFile(parent) || ts.isCaseOrDefaultClause(parent) ? parent.statements : undefined;
      const unmet = knownWhen(expression, false, module, modules);
      const after = rest && unmet.length && isLast(thenStatement, module, modules) ? rest : undefined;
      settle(unmet, elseStatement ?? after?.[after.indexOf(node) + 1], after?.at(-1) ?? elseStatement);
      /* `if (!SORTS.includes(sort)) sort = "name";`: past it, `sort` is one of the list, or that. */
      const given = rest && !after && !elseStatement && unmet.length ? resetBy(thenStatement, module, modules) : null;
      if (rest && given !== null) settle(unmet.filter(({ value }) => value === given), rest[rest.indexOf(node) + 1], rest.at(-1));
    }
    /* `isKnown(name) && name`, `!isKnown(name) || load(name)`; of a long row of tests, only the first. */
    if (ts.isBinaryExpression(node) && (node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || node.operatorToken.kind === ts.SyntaxKind.BarBarToken) && node.left.end - node.left.pos <= LONGEST_ROW) {
      settle(knownWhen(node.left, node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken, module, modules), node.right, node.right);
    }
    if (ts.isConditionalExpression(node)) {
      settle(knownWhen(node.condition, true, module, modules), node.whenTrue, node.whenTrue);
      settle(knownWhen(node.condition, false, module, modules), node.whenFalse, node.whenFalse);
    }
    /* `SORTS[key]` and `SORTS.get(key)`: whatever the key is, what is there is the program's own. */
    const [collection, key] = ts.isElementAccessExpression(node) ? [node.expression, node.argumentExpression] : [ts.isCallExpression(node) ? calledOn(node, 'get') : null, ts.isCallExpression(node) ? node.arguments[0] : undefined];
    if (collection && key && !isLiteral(unwrap(key))) {
      const fixed = fixedOf(collection, module, modules);
      if (fixed?.kind === (ts.isElementAccessExpression(node) ? 'record' : 'map')) edits.push({ from: key.getStart(source), to: key.end, text: fixed.key });
    }
    /* `for (const tag of tags)` of a list that a test has settled. */
    if (ts.isForOfStatement(node) && ts.isVariableDeclarationList(node.initializer)) {
      const [one] = node.initializer.declarations;
      const list = asked(node.expression);
      const at = lineAt(node.getStart(source));
      if (one && list !== null && marks.some(({ name, from, to }) => name === list && from <= at && at <= to)) mark(one, node);
    }
    if (ts.isVariableDeclaration(node) && node.initializer && isOwn(node.initializer, module, modules)) {
      let around: ts.Node = node;
      while (around.parent && !ts.isBlock(around) && !ts.isSourceFile(around)) around = around.parent;
      mark(node, around);
    }
    /* A name without its directories, put behind a directory of the program's: `path.join(ROOT, path.basename(name))`. Not where a whole directory is read or removed, since the name may be `..`. */
    if (!removes && ts.isCallExpression(node) && ['path.join', 'path.resolve'].includes(chainOf(node.expression)?.text ?? '')) {
      node.arguments.slice(1).forEach(given => {
        const one = unwrap(given);
        if (ts.isCallExpression(one) && chainOf(one.expression)?.text === 'path.basename') edits.push({ from: given.getStart(source), to: given.end, text: '\'a\'' });
      });
    }
    const plain = harmless(node);
    if (plain) edits.push({ from: plain.node.getStart(source), to: plain.node.end, text: plain.text });
  });
  return { text: edited(source.text, [...edits, ...texts]), marks };
}
