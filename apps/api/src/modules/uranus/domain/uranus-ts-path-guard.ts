// A guard proves only a restriction on normalized path strings. Filesystem
// resolution, including symbolic links, still requires validation.
import { posix, win32 } from 'node:path';
import ts from 'typescript';
import { pathOperation } from './uranus-ts-filesystem.ts';
import { library } from './uranus-ts-libraries.ts';
import { constantText, constInitializer, globalName, member, methodReplaced, unwrap } from './uranus-ts-symbols.ts';

type Dialect = NonNullable<ReturnType<typeof pathOperation>>['dialect'];
/* What a relative path is known not to be: absolute, '..', something further up, or empty (the directory itself). */
type Exclusion = 'absolute' | 'parent' | 'ancestor' | 'itself';
type Exclusions = Map<ts.CallExpression, Set<Exclusion>>;

/* Stands for a directory known only at run time while its constant segments are applied. */
const RUNTIME = '/1/2/3/4/5/6/7/8';
const MAX_ROOT_DEPTH = 8;

/* Resolve immutable captures to the same AST value. Repeating a call or
 * reading a property twice does not establish identity. */
function captured(expression: ts.Expression, checker: ts.TypeChecker): ts.Expression | null {
  let node = unwrap(expression);
  for (let depth = 0; depth < 16; depth++) {
    if (!ts.isIdentifier(node)) return node;
    const init = constInitializer(node, checker);
    if (!init) return null;
    node = unwrap(init);
  }
  return null;
}

const nodeModule = (name: string, use: ts.Expression, checker: ts.TypeChecker): string | null => {
  const id = library(use, checker);
  return id && (id.package === name || id.package === 'node:' + name) ? id.name : null;
};

function importMeta(expression: ts.Expression, name: string): boolean {
  return ts.isPropertyAccessExpression(expression) && expression.name.text === name && ts.isMetaProperty(expression.expression) &&
    expression.expression.keywordToken === ts.SyntaxKind.ImportKeyword;
}

/* The module's own file: __filename, import.meta.filename, fileURLToPath(import.meta.url). */
function moduleFile(expression: ts.Expression, checker: ts.TypeChecker): boolean {
  const written = unwrap(expression);
  if (globalName(written, '__filename', checker)) return true;
  const node = captured(expression, checker);
  if (!node) return false;
  if (globalName(node, '__filename', checker) || importMeta(node, 'filename')) return true;
  if (!ts.isCallExpression(node) || node.arguments.length !== 1) return false;
  const [url] = node.arguments;
  return !!url && importMeta(unwrap(url), 'url') && nodeModule('url', node.expression, checker) === 'fileURLToPath';
}

/* A directory whose text is known only at run time and is absolute whatever it is, as it would read from RUNTIME: the
 * module's own directory, the working directory, or either (or the working directory alone, for resolve) with constant
 * segments applied. The working directory of a file that changes it is not known to be anyone's choice. */
function runtimePath(expression: ts.Expression, checker: ts.TypeChecker, depth = 0): string | null {
  if (depth > MAX_ROOT_DEPTH) return null;
  if (globalName(unwrap(expression), '__dirname', checker)) return RUNTIME;
  const node = captured(expression, checker);
  if (!node) return null;
  if (importMeta(node, 'dirname')) return RUNTIME;
  if (!ts.isCallExpression(node)) return null;
  const settled = !node.getSourceFile().text.includes('chdir');
  const [first, ...rest] = node.arguments;
  const method = member(node.expression, checker);
  if (!first && method?.name === 'cwd' && globalName(unwrap(method.base), 'process', checker)) {
    return settled && !methodReplaced(node, method.base, method.name, checker) ? RUNTIME : null;
  }
  const operation = pathOperation(node.expression, checker);
  if (operation?.dialect !== 'native') return null;
  if (operation.name === 'dirname') return first && !rest.length && moduleFile(first, checker) ? RUNTIME : null;
  if (operation.name !== 'join' && operation.name !== 'resolve') return null;
  const base = first ? runtimePath(first, checker, depth + 1) : null;
  if (base === null && (operation.name === 'join' || !settled)) return null;
  const segments = (base === null ? node.arguments : rest).map(segment => constantText(segment, checker));
  // A drive or a backslash means one thing on Windows and another elsewhere.
  if (segments.some(segment => segment === null || /[\0\\]|^[a-z]:/i.test(segment))) return null;
  return posix[operation.name](base ?? RUNTIME, ...segments.map(String));
}
/* Such a directory, when a constant names it: the program's own holds its settings and its source, and one above it may
 * be the whole disk, so neither restricts anything. */
function runtimeDirectory(expression: ts.Expression, checker: ts.TypeChecker): boolean {
  const path = runtimePath(expression, checker);
  return path !== null && !`${RUNTIME}/`.startsWith(path.endsWith('/') ? path : `${path}/`);
}

function directory(expression: ts.Expression, dialect: Dialect, checker: ts.TypeChecker): boolean {
  const value = constantText(expression, checker);
  if (value === null) return dialect === 'native' && runtimeDirectory(expression, checker);
  if (!value || value.includes('\0')) return false;
  if (dialect === 'win32') return /^[a-z]:\\/i.test(value) && win32.normalize(value) === value && value !== win32.parse(value).root;
  if (!posix.isAbsolute(value) || posix.normalize(value) !== value || value === '/') return false;
  // A native slash-rooted spelling must describe the same segments on Windows.
  return dialect === 'posix' || win32.normalize(value).split('\\').join('/') === value;
}

/* Whether the guards around a call keep `expression` inside a known directory; and, where the call acts on a directory as
 * a `whole`, off that directory itself. */
export function restrictedDirectory(expression: ts.Expression, guards: ReadonlyMap<ts.Node, boolean>, checker: ts.TypeChecker, whole = false): boolean {
  if (!guards.size) return false;
  const target = captured(expression, checker);
  if (!target || !ts.isCallExpression(target)) return false;
  const constructor = pathOperation(target.expression, checker);
  if (!constructor || (constructor.name !== 'join' && constructor.name !== 'resolve')) return false;
  const { dialect } = constructor;
  const first = target.arguments[0];
  // relative() resolves relative input against a working directory that can
  // change before the filesystem call. Require an already anchored target.
  const anchored = constructor.name === 'resolve' || (!!first && directory(first, dialect, checker));
  let budget = 64;

  function separator(expression: ts.Expression): boolean {
    const op = pathOperation(expression, checker);
    return op?.name === 'sep' && op.dialect === dialect;
  }

  /* `root + sep` or `${root}${sep}`; after a root, a plain '/' too: where the separator is another one it matches no
   * normalized path, so the check can only refuse more. */
  function prefix(expression: ts.Expression, parent: boolean): boolean {
    const node = captured(expression, checker);
    if (!node) return false;
    let left: ts.Expression | undefined, ends = false;
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      left = node.left;
      ends = separator(node.right) || (!parent && constantText(node.right, checker) === '/');
    } else if (ts.isTemplateExpression(node) && !node.head.text) {
      const [root, end, ...more] = node.templateSpans;
      left = root?.expression;
      ends = !more.length && (end ? !root?.literal.text && !end.literal.text && separator(end.expression) : !parent && root?.literal.text === '/');
    }
    if (!left || !ends) return false;
    return parent ? constantText(left, checker) === '..' : directory(left, dialect, checker);
  }

  /* relative(root, target) for this target and a known directory. */
  function relation(relative: ts.Expression): ts.CallExpression | null {
    const rel = captured(relative, checker);
    if (!anchored || !rel || !ts.isCallExpression(rel) || rel.arguments.length !== 2) return null;
    const [root, value] = rel.arguments;
    if (!root || !value || captured(value, checker) !== target || !directory(root, dialect, checker)) return null;
    const operation = pathOperation(rel.expression, checker);
    return operation?.name === 'relative' && operation.dialect === dialect ? rel : null;
  }

  const needed: readonly Exclusion[] = whole ? ['absolute', 'parent', 'ancestor', 'itself'] : ['absolute', 'parent', 'ancestor'];
  function exclude(relative: ts.Expression, parts: readonly Exclusion[], held: Exclusions): boolean {
    const rel = relation(relative);
    if (!rel) return false;
    const facts = held.get(rel) ?? new Set<Exclusion>();
    for (const part of parts) facts.add(part);
    held.set(rel, facts);
    return needed.every(part => facts.has(part));
  }

  /* The target is the directory itself: `target === root`, or a relative path that is empty. A read of it fails; a call
   * that takes a directory away takes it all. */
  function isRoot(value: ts.Expression, other: ts.Expression): boolean {
    if (whole) return false;
    if (captured(value, checker) === target) return directory(other, dialect, checker);
    return constantText(other, checker) === '' && !!relation(value);
  }

  const copy = (held: Exclusions): Exclusions => new Map([...held].map(([rel, facts]) => [rel, new Set(facts)]));

  function proves(condition: ts.Expression, taken: boolean, held: Exclusions): boolean {
    if (--budget < 0) return false;
    const node = unwrap(condition);
    if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) return proves(node.operand, !taken, held);
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind;
      // Only facts that hold together can populate the same relative-path proof.
      if (op === (taken ? ts.SyntaxKind.AmpersandAmpersandToken : ts.SyntaxKind.BarBarToken)) {
        return proves(node.left, taken, held) || proves(node.right, taken, held);
      }
      // Here only one side is known to hold, so each must prove the restriction alone.
      if (op === (taken ? ts.SyntaxKind.BarBarToken : ts.SyntaxKind.AmpersandAmpersandToken)) {
        return proves(node.left, taken, copy(held)) && proves(node.right, taken, copy(held));
      }
      if (op === (taken ? ts.SyntaxKind.EqualsEqualsEqualsToken : ts.SyntaxKind.ExclamationEqualsEqualsToken)) {
        return isRoot(node.left, node.right) || isRoot(node.right, node.left);
      }
      if (op !== (taken ? ts.SyntaxKind.ExclamationEqualsEqualsToken : ts.SyntaxKind.EqualsEqualsEqualsToken)) return false;
      const [value, text] = constantText(node.right, checker) === null ? [node.right, node.left] : [node.left, node.right];
      const other = constantText(text, checker);
      return other === '..' ? exclude(value, ['parent'], held) : other === '' && exclude(value, ['itself'], held);
    }
    if (taken && ts.isIdentifier(node)) return exclude(node, ['itself'], held);
    if (!ts.isCallExpression(node) || node.arguments.length !== 1) return false;
    const argument = node.arguments[0];
    if (!argument) return false;
    const method = member(node.expression, checker);
    if (method?.name === 'startsWith' && !methodReplaced(node, method.base, method.name, checker)) {
      if (taken) return captured(method.base, checker) === target && prefix(argument, false);
      // Refusing every relative path that starts with two dots refuses the parent and everything above it.
      if (constantText(argument, checker) === '..') return exclude(method.base, ['parent', 'ancestor'], held);
      return prefix(argument, true) && exclude(method.base, ['ancestor'], held);
    }
    if (taken) return false;
    const op = pathOperation(node.expression, checker);
    return op?.name === 'isAbsolute' && op.dialect === dialect && exclude(argument, ['absolute'], held);
  }

  const held: Exclusions = new Map();
  for (const [guard, taken] of guards) {
    if (budget <= 0) break;
    if (ts.isExpression(guard) && proves(guard, taken, held)) return true;
  }
  return false;
}
