/* Rewriting a program's text for the trace: every change keeps the number of its lines. */
import ts from 'typescript';
import { unwrap } from './uranus-ts-symbols.ts';

export interface Edit { readonly from: number; readonly to: number; readonly text: string }
export interface Piece { readonly at: number; readonly text: string }
/* Where something of a request that is now read in a line was read before: what a trace that begins there has to begin with. */
export interface Origin { readonly path: string; readonly line: number; readonly from: { readonly path: string; readonly line: number }; readonly note: string }
export const lineOf = (node: ts.Node): number => { const source = node.getSourceFile(); return source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1; };

const breaksIn = (text: string): number => text.split('\n').length - 1;

/* The text with each change made. Of two that overlap, the one that begins first and is longer is made alone; one that would add a line is not made. */
export function edited(text: string, edits: readonly Edit[]): string {
  let at = 0;
  const parts: string[] = [];
  for (const { from, to, text: said } of [...edits].sort((a, b) => a.from - b.from || b.to - a.to)) {
    const missing = breaksIn(text.slice(from, to)) - breaksIn(said);
    if (from < at || missing < 0) continue;
    parts.push(text.slice(at, from), said, '\n'.repeat(missing));
    at = to;
  }
  return [...parts, text.slice(at)].join('');
}
/* What stands for a range, each piece on the line that it comes from. */
export function laidOut(text: string, from: number, pieces: readonly Piece[], separator: string): string {
  let at = from;
  return pieces.map((piece, index) => {
    const gap = '\n'.repeat(piece.at > at ? breaksIn(text.slice(at, piece.at)) : 0);
    at = Math.max(at, piece.at);
    return `${gap}${index ? separator : ''}${piece.text}`;
  }).join('');
}

const KINDS: Readonly<Record<string, ts.ScriptKind>> = { jsx: ts.ScriptKind.JSX, tsx: ts.ScriptKind.TSX, ts: ts.ScriptKind.TS, mts: ts.ScriptKind.TS, cts: ts.ScriptKind.TS };
/* The program a file holds; null for one that is not whole, which is traced as it is. */
export function parsed(path: string, text: string): ts.SourceFile | null {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, KINDS[path.slice(path.lastIndexOf('.') + 1)] ?? ts.ScriptKind.JSX);
  const broken = 'parseDiagnostics' in source && Array.isArray(source.parseDiagnostics) && source.parseDiagnostics.length > 0;
  return broken ? null : source;
}
export function each(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, child => { each(child, visit); });
}

/* `req.query`, `ctx.request.body`, `input["name"]`, whatever a type says of it: the name it begins with, the keys, and its text without a blank. */
export interface Chain { readonly root: string; readonly keys: readonly string[]; readonly text: string }
const PLAIN_NAME = /^[A-Za-z_$][\w$]*$/;
export const accessed = (base: string, key: string): string => (PLAIN_NAME.test(key) ? `${base}.${key}` : `${base}[${JSON.stringify(key)}]`);
export function chainOf(expression: ts.Expression): Chain | null {
  const node = unwrap(expression);
  if (ts.isIdentifier(node)) return { root: node.text, keys: [], text: node.text };
  const key = ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.name) ? node.name.text
    : ts.isElementAccessExpression(node) && (ts.isStringLiteralLike(node.argumentExpression) || ts.isNumericLiteral(node.argumentExpression)) ? node.argumentExpression.text : null;
  const base = key !== null && (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) ? chainOf(node.expression) : null;
  return base && key !== null ? { root: base.root, keys: [...base.keys, key], text: accessed(base.text, key) } : null;
}

/* Whether a name stands for the variable: in `f(a)`, `{ a }` and `a.b`, and not in `b.a`, `{ a: 1 }`, a type, or where it is declared. */
export function isUse(node: ts.Identifier): boolean {
  const { parent } = node;
  if (ts.isPropertyAccessExpression(parent)) return parent.expression === node;
  if (ts.isPropertyAssignment(parent) || ts.isBindingElement(parent) || ts.isVariableDeclaration(parent) || ts.isParameter(parent) || ts.isPropertyDeclaration(parent)) return parent.initializer === node;
  if (ts.isShorthandPropertyAssignment(parent) || ts.isExportAssignment(parent)) return true;
  return !(ts.isFunctionLike(parent) || ts.isClassLike(parent) || ts.isImportSpecifier(parent) || ts.isImportClause(parent) || ts.isNamespaceImport(parent) || ts.isExportSpecifier(parent) ||
    ts.isTypeNode(parent) || ts.isQualifiedName(parent) || ts.isLabeledStatement(parent) || ts.isBreakOrContinueStatement(parent) || ts.isJsxAttribute(parent) || ts.isTypeElement(parent) ||
    ts.isEnumMember(parent) || ts.isInterfaceDeclaration(parent) || ts.isTypeAliasDeclaration(parent) || ts.isTypeParameterDeclaration(parent)) || (ts.isArrowFunction(parent) && parent.body === node);
}
export const usesIn = (node: ts.Node): ts.Identifier[] => {
  const found: ts.Identifier[] = [];
  each(node, one => { if (ts.isIdentifier(one) && isUse(one)) found.push(one); });
  return found;
};
export const isLiteral = (node: ts.Node | undefined): node is ts.LiteralExpression => node !== undefined && (ts.isStringLiteralLike(node) || ts.isNumericLiteral(node));
export type Declared = ReadonlyMap<string, readonly ts.Node[]>;
/* What a declaration holds in: the block, the loop or the function around it, or the whole file. */
const isScope = (node: ts.Node): boolean => !node.parent || ts.isBlock(node) || ts.isFunctionLike(node) || ts.isCaseBlock(node) || ts.isForStatement(node) || ts.isForOfStatement(node) || ts.isForInStatement(node);
const scopeOf = ({ parent }: ts.Node): ts.Node => (isScope(parent) ? parent : scopeOf(parent));
/* Whether a declaration holds in all of its file. */
export const isAtTop = (node: ts.Node): boolean => !scopeOf(node).parent;
/* The declarations of one name, each by what it holds in; nothing where two hold in the same. */
type Scopes = ReadonlyMap<ts.Node, ts.Node | undefined>;
const scopesOf = new WeakMap<readonly ts.Node[], Scopes>();
function byScope(all: readonly ts.Node[]): Scopes {
  const before = scopesOf.get(all);
  if (before) return before;
  const found = new Map<ts.Node, ts.Node | undefined>();
  all.forEach(one => { const scope = scopeOf(one); found.set(scope, found.has(scope) ? undefined : one); });
  scopesOf.set(all, found);
  return found;
}
const nearest = (node: ts.Node, scopes: Scopes): ts.Node | undefined => (scopes.has(node) || !node.parent ? scopes.get(node) : nearest(node.parent, scopes));
/* What declares a name: the file's only one of that name, or the one that it means where it stands. */
export function declarationOf(name: string, declared: Declared, at?: ts.Node): ts.Node | undefined {
  const all = declared.get(name) ?? [];
  const [only, another] = all;
  if (!another) return only;
  return at && nearest(at, byScope(all));
}
/* Each name that a file declares, with where: a variable, a parameter, a function, a class, an import. */
export function declaredIn(source: ts.Node): Declared {
  const found = new Map<string, ts.Node[]>();
  each(source, node => {
    if (!(ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node) || ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isClassDeclaration(node) ||
      ts.isImportSpecifier(node) || ts.isImportClause(node) || ts.isNamespaceImport(node) || ts.isImportEqualsDeclaration(node))) return;
    const { name } = node;
    if (!name || !ts.isIdentifier(name)) return;
    const others = found.get(name.text);
    if (others) others.push(node);
    else found.set(name.text, [node]);
  });
  return found;
}

/* The text of an expression with other texts for some of its names, or for some of what is in it, on one line and without its notes. */
export function rendered(node: ts.Node, source: ts.SourceFile, names: ReadonlyMap<string, string>, others?: ReadonlyMap<ts.Node, string>): string {
  const parts: string[] = [];
  let last = node.getStart(source);
  const write = (one: ts.Node): void => {
    const other = others?.get(one);
    if (other !== undefined) {
      if (one.getStart(source) > last) parts.push(' ');
      parts.push(ts.isShorthandPropertyAssignment(one.parent) ? `${one.getText(source)}: ${other}` : other);
      last = one.end;
      return;
    }
    const inner = one.getChildren(source).filter(child => !ts.isJSDoc(child));
    if (inner.length) { inner.forEach(write); return; }
    const from = one.getStart(source);
    if (one.end <= from) return;
    if (from > last) parts.push(' ');
    last = one.end;
    const said = ts.isIdentifier(one) && isUse(one) ? names.get(one.text) : undefined;
    if (said === undefined) parts.push(source.text.slice(from, one.end).replace(/\r?\n/g, String.raw`\n`));
    else parts.push(ts.isIdentifier(one) && ts.isShorthandPropertyAssignment(one.parent) ? `${one.text}: ${said}` : said);
  };
  write(node);
  return parts.join('');
}
