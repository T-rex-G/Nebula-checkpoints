/*
 * Values that are escaped for the place in a page where they stand, written as the text that they are there.
 *
 * `<h1>${escapeHtml(name)}</h1>` shows a name and no markup, whether a library escapes it or a function of the program's own
 * that replaces every `<`. In a script, in the address of a link or in an attribute without quotes that is not enough, and for
 * a statement or a shell it says nothing: there the value is followed as it is.
 */
import ts from 'typescript';
import { BYTES, escapesPage, putsBack, undoesEscape } from './uranus-sanitise.ts';
import { calledOn } from './uranus-ts-address.ts';
import { givenTo, type Module, type Modules, type Place as At } from './uranus-ts-modules.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { chainOf, declarationOf, each, edited, isLiteral, usesIn, type Edit } from './uranus-ts-text.ts';

const DEEPEST = 3;
/* What a function that escapes a value replaces in it; every library replaces both. */
type Signs = ReadonlySet<'<' | '"'>;
const BOTH: Signs = new Set(['<', '"']);

/* What a callee is of a library: `escape` of `he`, and no name for a library that is the one function itself. */
function takenAs(callee: ts.Expression, { imports }: Module): { readonly from: string; readonly name: string } | null {
  const chain = chainOf(callee);
  const taken = chain && imports.get(chain.root);
  if (!taken) return null;
  const isWhole = taken.name === '*' || taken.name === 'default';
  const [key, ...more] = chain.keys;
  if (more.length || (key !== undefined && !isWhole)) return null;
  return { from: taken.from, name: key ?? (isWhole ? '' : taken.name) };
}
function libraryOf(callee: ts.Expression, module: Module): Signs | null {
  const taken = takenAs(callee, module);
  return taken && escapesPage(taken.from, taken.name) ? BOTH : null;
}
/* The one thing that a function gives back. */
function resultOf(node: ts.Node): ts.Expression | null {
  if (!(ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) || ts.isMethodDeclaration(node)) || !node.body) return null;
  if (!ts.isBlock(node.body)) return unwrap(node.body);
  const last = node.body.statements.at(-1);
  return last && node.body.statements.slice(0, -1).every(ts.isVariableStatement) && ts.isReturnStatement(last) && last.expression ? unwrap(last.expression) : null;
}
/* The signs that `value.replace(/[&<>"]/g, …)` replaces, each time that they come. */
function replacedIn(expression: ts.Expression): { readonly signs: Signs; readonly from: ts.Expression } {
  const signs = new Set<'<' | '"'>();
  let node = unwrap(expression);
  for (let from = calledOn(node, 'replace', 'replaceAll'); from; from = calledOn(node, 'replace', 'replaceAll')) {
    const [what] = ts.isCallExpression(node) ? node.arguments : [];
    const [, pattern, flags = ''] = /^\/(.*)\/([a-z]*)$/s.exec(what?.getText() ?? '') ?? [];
    const isEvery = pattern !== undefined && flags.includes('g') && (/^\[[^\]^][^\]]*\]$/.test(pattern) || pattern.length === 1);
    const text = what && calledOn(node, 'replaceAll') && ts.isStringLiteralLike(what) ? what.text : '';
    (['<', '"'] as const).filter(sign => (isEvery ? pattern : text).includes(sign)).forEach(sign => { signs.add(sign); });
    node = unwrap(from);
  }
  return { signs, from: node };
}
/* What the function that is called escapes; null for one that does not, or may not. Each of the program's own is read once. */
type Read = Map<ts.Node, Signs | null>;
function escapes(callee: ts.Expression, module: Module, modules: Modules, read: Read, depth = 0): Signs | null {
  const library = libraryOf(callee, module);
  if (library || depth > DEEPEST) return library;
  const place = modules.named(module, callee);
  if (!place) return null;
  const before = read.get(place.node);
  if (before !== undefined) return before;
  read.set(place.node, null);
  const result = resultOf(place.node);
  let found: Signs | null = null;
  if (result && ts.isCallExpression(result) && !calledOn(result, 'replace', 'replaceAll')) {
    found = escapes(result.expression, place.module, modules, read, depth + 1);
  } else if (result) {
    const { signs, from } = replacedIn(result);
    const called = ts.isCallExpression(from) ? chainOf(from.expression) : null;
    /* `String(value).replace(…)`, `value.replace(…)`, `` `${value}`.replace(…) ``: the whole of what it is given. */
    const isWhole = chainOf(from) !== null || ts.isTemplateExpression(from) || (called !== null && /^(?:String|toString|trim)$/.test(called.keys.at(-1) ?? called.root));
    found = isWhole && signs.has('<') ? signs : null;
  }
  read.set(place.node, found);
  return found;
}

/* ---- Where a value stands in a page ---------------------------------------------------------------- */

/* Between tags, in the quotes of an attribute that only shows a text, or anywhere else. */
type Place = 'text' | 'quoted' | 'other';
const ATTRIBUTE = /\s(?:value|title|alt|placeholder|class|id|content|name|for|label|lang|aria-[\w-]+|data-[\w-]+)="[^"<>]*$/i;
const LONGEST_TAG = 1000;
/* What `<h1>…` is up to some place: the tag that is open there, or the script or style. */
class Page {
  private tag: string | null = null;
  private code: string | null = null;
  private hasTag = false;
  text(said: string): void {
    for (const [, before = '', sign = ''] of said.matchAll(/([^<>]*)([<>]?)/g)) {
      if (this.tag !== null && this.tag.length < LONGEST_TAG) this.tag += before;
      if (sign === '<') {
        /* In a script a `<` may be less-than: only its end ends it, and that shows in the tag that begins here. */
        this.tag = '';
        this.hasTag = true;
      } else if (sign === '>' && this.tag !== null) {
        const [, end, name = ''] = /^(\/?)([a-z][\w-]*)/i.exec(this.tag) ?? [];
        if (this.code === null) this.code = !end && /^(?:script|style)$/i.test(name) ? name.toLowerCase() : null;
        else if (end && name.toLowerCase() === this.code) this.code = null;
        this.tag = null;
      }
    }
  }
  value(): Place {
    if (this.code !== null || !this.hasTag) return 'other';
    if (this.tag === null) return 'text';
    const place = this.tag.length < LONGEST_TAG && ATTRIBUTE.test(this.tag) ? 'quoted' : 'other';
    this.tag += 'a';
    return place;
  }
}
type Places = Map<ts.Node, Place>;
/* Where each value of a template, or of a sum of texts, stands in what they make. */
function placesOf(whole: ts.Expression): Places {
  const [page, places]: [Page, Places] = [new Page(), new Map()];
  if (ts.isTemplateExpression(whole)) {
    page.text(whole.head.text);
    whole.templateSpans.forEach(({ expression, literal }) => { places.set(unwrap(expression), page.value()); page.text(literal.text); });
    return places;
  }
  const parts: ts.Expression[] = [];
  let left = whole;
  while (ts.isBinaryExpression(left) && left.operatorToken.kind === ts.SyntaxKind.PlusToken) { parts.push(unwrap(left.right)); left = unwrap(left.left); }
  [...parts, left].reverse().forEach(one => { if (ts.isStringLiteralLike(one)) page.text(one.text); else places.set(one, page.value()); });
  return places;
}
const isSum = (node: ts.Node): node is ts.BinaryExpression => ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken;
/* Whether a value whose signs are replaced is only text where it stands. */
function isText(node: ts.Node, signs: Signs, known: Map<ts.Node, Places>): boolean {
  let { parent } = node;
  while (ts.isParenthesizedExpression(parent)) ({ parent } = parent);
  let whole: ts.Node = ts.isTemplateSpan(parent) ? parent.parent : parent;
  while (isSum(whole) && (isSum(whole.parent) || ts.isParenthesizedExpression(whole.parent))) whole = whole.parent;
  while (ts.isParenthesizedExpression(whole)) whole = whole.expression;
  if (!ts.isTemplateExpression(whole) && !isSum(whole)) {
    /* `res.send(escapeHtml(name))`, `res.status(404).send(escapeHtml(name))`. */
    let on = ts.isCallExpression(parent) && parent.expression !== node ? calledOn(parent, 'send', 'end', 'write', 'html') : null;
    while (on && ts.isCallExpression(unwrap(on))) { const inner = unwrap(unwrap(on)); on = ts.isCallExpression(inner) && ts.isPropertyAccessExpression(inner.expression) ? inner.expression.expression : null; }
    return on !== null && /^(?:res|response|reply|c)$/.test(chainOf(on)?.text ?? '');
  }
  const places = known.get(whole) ?? placesOf(whole);
  known.set(whole, places);
  const place = places.get(node);
  return place === 'text' || (place === 'quoted' && signs.has('"'));
}

/* ---- What is given back afterwards ------------------------------------------------------------------- */

/* What a call gives back from how it was written: `html` of `he.decode(html)`, of `html.replace(/&lt;/g, "<")` and of `atob(html)`. */
function undoneBy(call: ts.CallExpression, module: Module): ts.Expression | null {
  const [first, second] = call.arguments;
  if (!first) return null;
  const by = second && isLiteral(second) ? second.text : null;
  const on = calledOn(call, 'replace', 'replaceAll');
  if (on) {
    const sought = ts.isStringLiteralLike(first) ? first.text : /^\/([^]*)\/[a-z]*$/.exec(first.getText())?.[1];
    return sought !== undefined && putsBack(sought, by) ? on : null;
  }
  const chain = chainOf(call.expression);
  if (!chain) return null;
  if (chain.text === 'atob' || (chain.text === 'Buffer.from' && by !== null && BYTES.has(by))) return first;
  const taken = takenAs(call.expression, module);
  const how = (taken && undoesEscape(taken.from, taken.name)) ?? undoesEscape('', chain.keys.at(-1) ?? chain.root);
  return how === null ? null : first;
}
/* What a program says where it has such a call: `unescape(text)`, `Buffer.from(text, "hex")`, `replace(/&lt;/`. */
const UNDOES = /\b\w*(?:decode|unescape|unquote|unhex|atob)\w*\s*\(|['"](?:base64(?:url)?|hex)['"]|replace(?:All)?\(\s*(?:\/|['"])[&%]/i;

/* What a function gives back, wherever it does. */
function resultsOf({ module, node }: At): readonly At[] {
  if (!(ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)) || !node.body) return [];
  if (!ts.isBlock(node.body)) return [{ module, node: node.body }];
  const found: At[] = [];
  const visit = (one: ts.Node): void => {
    if (ts.isFunctionLike(one)) return;
    if (ts.isReturnStatement(one) && one.expression) found.push({ module, node: one.expression });
    ts.forEachChild(one, visit);
  };
  ts.forEachChild(node.body, visit);
  return found;
}
/* The calls of each function of the program, and what each name of a file is given after it is declared: gone through once, where a value comes from one of them. */
class Sources {
  private readonly modules: Modules;
  private calls: Map<ts.Node, At[]> | null = null;
  private readonly given = new Map<Module, Map<string, ts.Expression[]>>();
  constructor(modules: Modules) { this.modules = modules; }

  callsOf(called: ts.Node): readonly At[] {
    const calls = this.calls ?? new Map<ts.Node, At[]>();
    if (!this.calls) {
      this.calls = calls;
      this.modules.all.forEach(module => {
        each(module.source, node => {
          const own = ts.isCallExpression(node) ? this.modules.named(module, node.expression)?.node : undefined;
          const others = own && calls.get(own);
          if (others) others.push({ module, node });
          else if (own) calls.set(own, [{ module, node }]);
        });
      });
    }
    return calls.get(called) ?? [];
  }
  givenTo(name: string, module: Module): readonly ts.Expression[] {
    const given = this.given.get(module) ?? new Map<string, ts.Expression[]>();
    if (!this.given.has(module)) {
      this.given.set(module, given);
      each(module.source, node => {
        if (!ts.isBinaryExpression(node) || !ts.isIdentifier(node.left)) return;
        if (node.operatorToken.kind !== ts.SyntaxKind.EqualsToken && node.operatorToken.kind !== ts.SyntaxKind.PlusEqualsToken) return;
        const others = given.get(node.left.text);
        if (others) others.push(node.right);
        else given.set(node.left.text, [node.right]);
      });
    }
    return given.get(name) ?? [];
  }
  /* What a value is made of: the parts of a page, what a name is given, what a function gives back; and for a parameter, what the function is called with. */
  of({ module, node }: At): readonly At[] {
    const here = (...nodes: readonly (ts.Node | undefined)[]): readonly At[] => nodes.flatMap(one => (one ? [{ module, node: one }] : []));
    if (ts.isTemplateExpression(node)) return here(...node.templateSpans.map(({ expression }) => expression));
    if (ts.isBinaryExpression(node)) return here(node.left, node.right);
    if (ts.isConditionalExpression(node)) return here(node.whenTrue, node.whenFalse);
    if (ts.isArrayLiteralExpression(node)) return here(...node.elements);
    if (ts.isAwaitExpression(node)) return here(node.expression);
    if (ts.isIdentifier(node)) {
      const at = declarationOf(node.text, module.declared, node);
      if (at && ts.isVariableDeclaration(at)) return here(at.initializer, ...this.givenTo(node.text, module));
      if (!at || !ts.isParameter(at)) return [];
      const place = at.parent.parameters.indexOf(at);
      return this.callsOf(at.parent).flatMap(({ module: from, node: call }) => { const one = ts.isCallExpression(call) ? call.arguments[place] : undefined; return one ? [{ module: from, node: one }] : []; });
    }
    if (!ts.isCallExpression(node)) return [];
    const own = this.modules.named(module, node.expression);
    const results = own ? resultsOf(own) : [];
    return results.length ? results : here(ts.isPropertyAccessExpression(node.expression) ? node.expression.expression : undefined, ...node.arguments);
  }
}
/* All that is given back somewhere in the program, with all that it is made of. What is escaped there does not stay escaped. */
const undone = new WeakMap<Modules, ReadonlySet<ts.Node>>();
function undoneIn(modules: Modules): ReadonlySet<ts.Node> {
  const before = undone.get(modules);
  if (before) return before;
  const found = new Set<ts.Node>();
  undone.set(modules, found);
  if (!modules.has(UNDOES)) return found;
  const [todo, sources]: [At[], Sources] = [[], new Sources(modules)];
  modules.all.forEach(module => { each(module.source, node => { const from = ts.isCallExpression(node) ? undoneBy(node, module) : null; if (from) todo.push({ module, node: from }); }); });
  for (let next = todo.pop(); next; next = todo.pop()) {
    const node = ts.isExpression(next.node) ? unwrap(next.node) : next.node;
    if (found.has(node)) continue;
    found.add(node);
    todo.push(...sources.of({ module: next.module, node }));
  }
  return found;
}

export function escapedRead(module: Module, modules: Modules): string {
  const { source } = module;
  const edits: Edit[] = [];
  /* No file that takes one of the libraries, and none that writes a sign as a page does. */
  if (!modules.has(/&lt;|&#60;|&#x3c;|['"](?:escape-html|lodash[\w./-]*|underscore|he|ent|validator|html-escaper|html-entities|entities|escape-goat)['"]|replace(?:All)?\([^)\n]{0,40}</i)) return source.text;
  const [read, places]: [Read, Map<ts.Node, Places>] = [new Map(), new Map()];
  let uses: Map<string, ts.Identifier[]> | null = null;
  const usesOf = (name: string): readonly ts.Identifier[] => {
    if (!uses) {
      const found = new Map<string, ts.Identifier[]>();
      usesIn(source).forEach(one => { const list = found.get(one.text); if (list) list.push(one); else found.set(one.text, [one]); });
      uses = found;
    }
    return uses.get(name) ?? [];
  };
  each(source, node => {
    if (!ts.isCallExpression(node)) return;
    const signs = escapes(node.expression, module, modules, read);
    if (!signs || undoneIn(modules).has(node)) return;
    const { parent } = node;
    /* `const title = escapeHtml(name)`, where every use of it is text. */
    const name = ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name) && givenTo(parent.name.text, module) === node ? parent.name.text : null;
    const own = name === null ? [node] : usesOf(name);
    if (own.length > 0 && own.every(one => isText(one, signs, places))) edits.push({ from: node.getStart(source), to: node.end, text: '\'a\'' });
  });
  return edited(source.text, edits);
}
