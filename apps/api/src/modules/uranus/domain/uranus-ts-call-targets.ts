// Runtime dispatch for the bounded virtual project. A member's inferred type
// alone does not identify the function the application will actually call.
import ts from 'typescript';
import { member, unwrap } from './uranus-ts-symbols.ts';

export type RuntimeFunction = ts.FunctionLikeDeclaration & { body: ts.ConciseBody };
export function hasBody(fn: ts.FunctionLikeDeclaration): fn is RuntimeFunction { return fn.body !== undefined; }
type Initializer = (use: ts.Identifier, otherRead: (ref: ts.Identifier) => boolean) => ts.Expression | null;

export function privateBindingScope(visit: () => boolean) {
  const modules = new WeakMap<ts.SourceFile, boolean>();
  // Script-level lexical bindings can be accessed by other classic scripts.
  // The virtual compiler's forced module mode is not proof of runtime privacy.
  return function privateScope(decl: ts.VariableDeclaration): boolean {
    const statement = decl.parent.parent;
    if (!ts.isSourceFile(statement.parent)) return true;
    const file = statement.parent;
    let known = modules.get(file);
    if (known === undefined) {
      known = file.statements.some(s => visit() && (ts.isImportDeclaration(s) && !s.importClause?.isTypeOnly ||
        ts.isExportAssignment(s) || ts.isExportDeclaration(s) && !s.isTypeOnly ||
        (ts.canHaveModifiers(s) && ts.getModifiers(s)?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))));
      modules.set(file, known);
    }
    return known;
  };
}

export function callTargets(checker: ts.TypeChecker, symbol: (node: ts.Node) => ts.Symbol | undefined,
  overwritten: (id: ts.Symbol) => boolean, initializer: Initializer, visit: () => boolean, privateScope: (decl: ts.VariableDeclaration) => boolean) {
  const tables = new WeakMap<ts.ObjectLiteralExpression, ReadonlyMap<string, RuntimeFunction> | null>();
  const independent = new WeakMap<RuntimeFunction, boolean>();

  // An invoked sibling may leak the receiver through its implicit this binding.
  function receiverIndependent(fn: RuntimeFunction): boolean {
    const cached = independent.get(fn);
    if (cached !== undefined) return cached;
    const stack: ts.Node[] = [fn];
    while (stack.length) {
      const node = stack.pop();
      if (!node || !visit()) return false;
      if (node.kind === ts.SyntaxKind.ThisKeyword || node.kind === ts.SyntaxKind.SuperKeyword ||
          ts.isWithStatement(node) || (ts.isIdentifier(node) && node.text === 'eval')) {
        independent.set(fn, false);
        return false;
      }
      ts.forEachChild(node, child => { stack.push(child); });
    }
    independent.set(fn, true);
    return true;
  }

  function method(receiver: ts.Identifier, key: string, depth: number): RuntimeFunction | undefined {
    const decl = checker.getSymbolAtLocation(receiver)?.valueDeclaration;
    if (!decl || !ts.isVariableDeclaration(decl) || !decl.initializer || !ts.isObjectLiteralExpression(decl.initializer) ||
        !(decl.parent.flags & ts.NodeFlags.Const) || decl.end > receiver.getStart() ||
        (ts.getCombinedModifierFlags(decl) & ts.ModifierFlags.Export)) return;
    const object = decl.initializer;
    const cached = tables.get(object);
    if (cached !== undefined) return cached?.get(key);
    tables.set(object, null);
    if (!privateScope(decl)) return;
    const methods = new Map<string, RuntimeFunction>();
    for (const prop of object.properties) {
      if (!visit() || !prop.name || (!ts.isIdentifier(prop.name) && !ts.isStringLiteralLike(prop.name))) return;
      const name = prop.name.text;
      if (name === '__proto__' || methods.has(name)) return;
      let value = ts.isPropertyAssignment(prop) ? unwrap(prop.initializer) : undefined;
      if (ts.isShorthandPropertyAssignment(prop) && !prop.objectAssignmentInitializer) {
        const binding = checker.getShorthandAssignmentValueSymbol(prop)?.declarations;
        const d = binding?.length === 1 ? binding[0] : undefined;
        if (d && (ts.isImportSpecifier(d) || ts.isImportClause(d) || ts.isVariableDeclaration(d) || ts.isFunctionDeclaration(d)) &&
            d.name && ts.isIdentifier(d.name)) value = d.name;
      }
      const fn = ts.isMethodDeclaration(prop) && hasBody(prop) ? prop :
        value && (ts.isFunctionExpression(value) || ts.isArrowFunction(value) || ts.isIdentifier(value)) ? target(value, depth + 1) : undefined;
      if (!fn || fn.asteriskToken || !receiverIndependent(fn)) return;
      methods.set(name, fn);
    }
    function invokesOwnMethod(ref: ts.Identifier): boolean {
      const access = ref.parent;
      if (!ts.isPropertyAccessExpression(access) && !ts.isElementAccessExpression(access)) return false;
      const slot = member(access);
      return access.expression === ref && !!slot && methods.has(slot.name) &&
        ts.isCallExpression(access.parent) && access.parent.expression === access;
    }
    if (!invokesOwnMethod(receiver) || initializer(receiver, invokesOwnMethod) !== object) return;
    tables.set(object, methods);
    return methods.get(key);
  }

  function target(expression: ts.Expression, depth = 0): RuntimeFunction | undefined {
    if (depth > 8 || !visit()) return;
    const node = unwrap(expression);
    if (ts.isFunctionExpression(node) || ts.isArrowFunction(node)) return node;
    const access = member(node);
    if (access) {
      if (!ts.isIdentifier(access.base)) return;
      const decls = checker.getSymbolAtLocation(access.base)?.declarations;
      if (decls?.length !== 1 || !decls[0]) return;
      if (!ts.isNamespaceImport(decls[0])) return method(access.base, access.name, depth);
      if (decls[0].parent.isTypeOnly) return;
    } else if (!ts.isIdentifier(node)) return;
    const id = symbol(access?.key ?? node);
    const fn = id?.valueDeclaration;
    if (!id || overwritten(id)) return;
    if (fn && ts.isFunctionDeclaration(fn) && hasBody(fn)) return fn;
    if (fn && ts.isVariableDeclaration(fn) && ts.isVariableDeclarationList(fn.parent) &&
        (fn.parent.flags & ts.NodeFlags.Const) && fn.initializer) return target(fn.initializer, depth + 1);
    return;
  }
  return target;
}
