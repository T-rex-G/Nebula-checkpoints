/*
 * What the files of a program declare at their top, export, and take from each other, by relative imports alone. Names are
 * followed as they are written: no file is loaded, and nothing outside the program is looked for.
 */
import path from 'node:path';
import ts from 'typescript';
import { CHANGERS, changesIn, putsWords, type Asked, type Changes, type Taken } from './uranus-ts-changes.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { chainOf, declarationOf, declaredIn, each, isAtTop, type Declared } from './uranus-ts-text.ts';

export interface Module {
  readonly path: string;
  readonly source: ts.SourceFile;
  /* What each name of the file's top level is, where it is only given once. */
  readonly locals: ReadonlyMap<string, ts.Node>;
  readonly exports: ReadonlyMap<string, ts.Node>;
  /* What a name of the file is in another file: its export, or `*` for all of them. */
  readonly imports: ReadonlyMap<string, Taken>;
  readonly declared: Declared;
  /* The names whose value is changed after it is given: `list.push(…)`, `map.key = …`, `check = …`. */
  readonly changed: ReadonlySet<string>;
  /* Those whose collection may be changed in some other way, and what the file may change of others. */
  readonly touches: Changes;
}
export interface Place { readonly module: Module; readonly node: ts.Node }

const WHOLE = 'default';
/* How far a name is followed from file to file. */
const FARTHEST = 8;
const has = (node: ts.Node, kind: ts.SyntaxKind): boolean => ts.canHaveModifiers(node) && Boolean(ts.getModifiers(node)?.some(one => one.kind === kind));
/* `./http` of `require('./http')`; null for a package and for any other call. */
function requiredFrom(node: ts.Expression): string | null {
  const call = unwrap(node);
  const [from] = ts.isCallExpression(call) && ts.isIdentifier(call.expression) && call.expression.text === 'require' ? call.arguments : [];
  return from && ts.isStringLiteralLike(from) ? from.text : null;
}
/* The name that a changed thing begins with: `LIST` of `LIST.push(x)`, `LIST[0] = x`, `delete LIST.a`, `Object.assign(LIST, x)`. */
function changedBy(node: ts.Node): string | undefined {
  const rootOf = (expression: ts.Expression | undefined): string | undefined => {
    let base = expression && unwrap(expression);
    while (base && (ts.isPropertyAccessExpression(base) || ts.isElementAccessExpression(base))) base = unwrap(base.expression);
    return base && ts.isIdentifier(base) ? base.text : undefined;
  };
  if (ts.isDeleteExpression(node)) return rootOf(node.expression);
  if (ts.isBinaryExpression(node)) return node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment ? rootOf(node.left) : undefined;
  if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return undefined;
  if (chainOf(node.expression)?.text === 'Object.assign') return rootOf(node.arguments[0]);
  const { text } = node.expression.name;
  /* `LIST.push("c")` adds another text of the program's own. */
  return CHANGERS.has(text) && !putsWords(node, text) ? rootOf(node.expression.expression) : undefined;
}

/* `before`: what the file changes, where that was asked of it in an earlier form. What is written in place of something else changes nothing more. */
export function moduleOf(filePath: string, source: ts.SourceFile, before?: Pick<Module, 'changed' | 'touches'>): Module {
  const [locals, exported] = [new Map<string, ts.Node>(), new Map<string, ts.Node>()];
  const imports = new Map<string, Taken>();
  const changed = new Set<string>();
  const valueOf = (one: ts.ObjectLiteralElementLike): ts.Node => {
    if (ts.isPropertyAssignment(one)) return one.initializer;
    return ts.isShorthandPropertyAssignment(one) ? one.name : one;
  };
  const exportAll = (node: ts.Expression): void => {
    const value = unwrap(node);
    exported.set(WHOLE, value);
    if (ts.isObjectLiteralExpression(value)) value.properties.forEach(one => { if (one.name && (ts.isIdentifier(one.name) || ts.isStringLiteralLike(one.name))) exported.set(one.name.text, valueOf(one)); });
  };
  const declare = ({ name, initializer }: ts.VariableDeclaration, isConst: boolean, isExported: boolean): void => {
    const from = initializer && requiredFrom(initializer);
    /* `const NAMES = require('./names').NAMES`. */
    const taken = initializer && unwrap(initializer);
    const field = taken && ts.isPropertyAccessExpression(taken) ? taken : null;
    const whole = field && requiredFrom(field.expression);
    if (ts.isIdentifier(name) && initializer) {
      if (from) imports.set(name.text, { from, name: '*' });
      else if (field && whole) imports.set(name.text, { from: whole, name: field.name.text });
      else if (isConst) locals.set(name.text, initializer);
      if (isExported && isConst) exported.set(name.text, initializer);
    } else if (ts.isObjectBindingPattern(name) && from) {
      name.elements.forEach(({ name: own, propertyName }) => {
        const key = propertyName ?? own;
        if (ts.isIdentifier(own) && ts.isIdentifier(key)) imports.set(own.text, { from, name: key.text });
      });
    }
  };
  source.statements.forEach(statement => {
    if (ts.isFunctionDeclaration(statement)) {
      if (statement.name) locals.set(statement.name.text, statement);
      if (has(statement, ts.SyntaxKind.ExportKeyword)) exported.set(has(statement, ts.SyntaxKind.DefaultKeyword) ? WHOLE : statement.name?.text ?? WHOLE, statement);
    } else if (ts.isClassDeclaration(statement)) {
      if (statement.name) locals.set(statement.name.text, statement);
      if (has(statement, ts.SyntaxKind.ExportKeyword)) exported.set(has(statement, ts.SyntaxKind.DefaultKeyword) ? WHOLE : statement.name?.text ?? WHOLE, statement);
    } else if (ts.isVariableStatement(statement)) {
      const isConst = Boolean(statement.declarationList.flags & ts.NodeFlags.Const);
      statement.declarationList.declarations.forEach(one => { declare(one, isConst, has(statement, ts.SyntaxKind.ExportKeyword)); });
    } else if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier)) {
      const from = statement.moduleSpecifier.text;
      const { name, namedBindings } = statement.importClause ?? {};
      if (name) imports.set(name.text, { from, name: WHOLE });
      if (namedBindings && ts.isNamespaceImport(namedBindings)) imports.set(namedBindings.name.text, { from, name: '*' });
      else if (namedBindings) namedBindings.elements.forEach(one => { imports.set(one.name.text, { from, name: (one.propertyName ?? one.name).text }); });
    } else if (ts.isExportAssignment(statement)) {
      exportAll(statement.expression);
    } else if (ts.isExportDeclaration(statement) && !statement.moduleSpecifier && statement.exportClause && ts.isNamedExports(statement.exportClause)) {
      statement.exportClause.elements.forEach(one => { const own = one.propertyName ?? one.name; if (ts.isIdentifier(own)) exported.set(one.name.text, own); });
    } else if (ts.isExpressionStatement(statement) && ts.isBinaryExpression(statement.expression) && statement.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const { left, right } = statement.expression;
      const said = chainOf(left)?.text ?? '';
      /* `exports.read = …`, `module.exports.read = …`; not `module.exports = …`. */
      const [, key] = /^(?:module\.)?exports\.([\w$]+)$/.exec(said) ?? [];
      if (said === 'module.exports') exportAll(right);
      else if (key !== undefined && key !== 'exports') exported.set(key, unwrap(right));
    }
  });
  const declared = declaredIn(source);
  const found = { path: filePath, source, locals, exports: exported, imports, declared };
  if (before) return { ...found, ...before };
  each(source, node => { const name = changedBy(node); if (name !== undefined) changed.add(name); });
  return { ...found, changed, touches: changesIn({ source, imports, declared }, locals, requiredFrom) };
}

/* The value of a name that is given once and never changes. */
export function givenTo(name: string, { declared }: Module, at?: ts.Node): ts.Expression | null {
  const found = declarationOf(name, declared, at);
  return found && ts.isVariableDeclaration(found) && found.initializer && ts.getCombinedNodeFlags(found) & ts.NodeFlags.Const ? found.initializer : null;
}

const ENDINGS = ['', '.js', '.ts', '.mjs', '.cjs', '.mts', '.cts', '.jsx', '.tsx', '/index.js', '/index.ts', '/index.mjs', '/index.cjs'];
/* The file that a relative path means where it is written: `./store.js` may be written for `store.ts`. */
export function fileFrom<T>(files: ReadonlyMap<string, T>, filePath: string, specifier: string): T | undefined {
  if (!specifier.startsWith('.')) return undefined;
  const base = path.posix.join(path.posix.dirname(filePath), specifier);
  return [base, base.replace(/\.([cm]?)js$/, '.$1ts')].flatMap(one => ENDINGS.map(ending => files.get(one + ending))).find(Boolean);
}

/* What is kept of a file whose tree is not: what it says, takes from others and changes, and where it leaves something for another function (uranus-ts-state.ts). */
export interface Outline {
  readonly path: string;
  readonly text: string;
  readonly imports: Module['imports'];
  readonly changed: Module['changed'];
  readonly touches: Module['touches'];
  readonly left: readonly string[];
}
/* What a file does to a name of another one, or to all of them (`*`): which file, or null where the path means none of these. `by` which file, and under which name of its own, where it has one. */
interface Reach { readonly at: string | null; readonly name: string; readonly isGiven: boolean; readonly by: string; readonly own?: string }
/* The same for all of these files, as far as it reaches one of them. It is asked once: no name changes its meaning while they are gone through. */
export function reachesOf(files: readonly Pick<Outline, 'path' | 'imports' | 'changed' | 'touches'>[], paths: ReadonlyMap<string, string>): readonly Reach[] {
  return files.flatMap(({ path: by, imports, changed, touches: { loose, elsewhere } }) => {
    const named = [...new Set([...changed, ...loose])].flatMap(own => { const taken = imports.get(own); return taken ? [{ ...taken, isGiven: changed.has(own), own }] : []; });
    return [...elsewhere, ...named].flatMap(({ from, name, isGiven, own }): Reach[] => {
      const to = fileFrom(paths, by, from);
      return to === undefined && (name === '*' || !from.startsWith('.')) ? [] : [{ at: to ?? null, name, isGiven, by, own }];
    });
  });
}
/* A name of a file, and a path from it, that lead to something: `names` and `["NAMES"]` for `names.NAMES`. */
export interface Handle extends Pick<Asked, 'name' | 'where' | 'path'> { readonly module: Module }
const put = <K, V>(into: Map<K, V[]>, key: K, value: V): void => {
  const others = into.get(key);
  if (others) others.push(value);
  else into.set(key, [value]);
};
export class Modules {
  private readonly byPath: ReadonlyMap<string, Module>;
  /* What the program's other files say: those that no request reaches, and those that are gone through at another time. */
  readonly others: readonly Outline[];
  /* What any file gives anew or changes, whichever name it has there: a list that one file exports may grow in another. And the collections that may change in any other way. */
  private readonly changed = new Set<ts.Node>();
  private readonly loose = new Set<ts.Node>();
  /* Those of the last that change in a file that is not here, or by no name that can be followed. */
  private readonly open = new Set<ts.Node>();
  /* The files that export each name, and the names whose exports were all noted already. */
  private readonly exporting = new Map<string, Module[]>();
  private readonly everywhere = new Map<Set<ts.Node>, Set<string>>();
  constructor(modules: readonly Module[], reaches: readonly Reach[], others: readonly Outline[]) {
    this.byPath = new Map(modules.map(module => [module.path, module]));
    this.others = others;
    modules.forEach(module => { module.exports.forEach((_, name) => { put(this.exporting, name, module); }); });
    modules.forEach(module => {
      module.changed.forEach(name => { this.note(this.changed, this.value(module, name)?.node); });
      module.touches.loose.forEach(name => {
        this.note(this.loose, this.value(module, name)?.node, module.locals.get(name));
        this.noteExport(this.loose, module, name);
      });
      module.touches.exported.forEach(name => { this.noteExport(this.loose, module, name); });
    });
    reaches.forEach(({ at, name, isGiven, by, own }) => {
      const other = at === null ? undefined : this.byPath.get(at);
      const isFollowed = own !== undefined && this.byPath.has(by) && other && (name === '*' || other.exports.has(name));
      [...isGiven ? [this.changed] : [], this.loose, ...isFollowed ? [] : [this.open]].forEach(into => { this.noteReached(into, at, name); });
    });
  }
  /* What a file does to a name of another one is done to what that one exports. */
  private noteReached(into: Set<ts.Node>, at: string | null, name: string): void {
    const other = at === null ? undefined : this.byPath.get(at);
    if (name === '*') { if (other) [...other.exports.keys()].forEach(one => { this.noteExport(into, other, one); }); return; }
    if (other?.exports.has(name)) { this.noteExport(into, other, name); return; }
    /* A file that only hands the name on, or is not here: every file's export of the name is meant, once for all. */
    const before = this.everywhere.get(into) ?? new Set<string>();
    if (before.has(name)) return;
    this.everywhere.set(into, before.add(name));
    (this.exporting.get(name) ?? []).forEach(module => { this.noteExport(into, module, name); });
  }
  private note(into: Set<ts.Node>, ...nodes: readonly (ts.Node | undefined)[]): void {
    nodes.forEach(node => { if (node) into.add(ts.isExpression(node) ? unwrap(node) : node); });
  }
  /* What an export is, and what it stands for: `exports.NAMES = NAMES`. */
  private noteExport(into: Set<ts.Node>, module: Module, name: string): void {
    const node = module.exports.get(name);
    if (node) this.note(into, node, this.follow(module, node, 0)?.node);
  }

  get all(): readonly Module[] { return [...this.byPath.values()]; }
  get(filePath: string): Module | undefined { return this.byPath.get(filePath); }
  isChanged(node: ts.Node): boolean { return this.changed.has(node); }
  /* Whether a collection may have other things in it than where it is given. */
  mayChange(node: ts.Node): boolean { return this.changed.has(node) || this.loose.has(node); }
  /* And whether that is done where it cannot be looked at. */
  isOpen(node: ts.Node): boolean { return this.open.has(node); }
  private readonly asked = new Map<string, boolean>();
  /* Whether any file says this; each question is put to the files once. */
  has(said: RegExp): boolean {
    const known = this.asked.get(said.source) ?? ([...this.byPath.values()].some(({ source }) => said.test(source.text)) || this.others.some(({ text }) => said.test(text)));
    this.asked.set(said.source, known);
    return known;
  }
  classOf(module: Module, name: string): ts.ClassDeclaration | null {
    const place = this.value(module, name);
    return place && ts.isClassDeclaration(place.node) ? place.node : null;
  }
  /* What a name of a file stands for, wherever it is given; nothing for one that is given twice in its file. */
  value(module: Module, name: string): Place | null { return module.declared.get(name)?.length === 1 ? this.top(module, name) : null; }
  /* The same at the top of the file, whatever else one of its functions calls so. */
  top(module: Module, name: string, depth = 0): Place | null {
    if (depth > FARTHEST) return null;
    const local = module.locals.get(name);
    if (local) return this.follow(module, local, depth);
    const imported = module.imports.get(name);
    return imported ? this.exported(module, imported.from, imported.name, depth) : null;
  }
  private follow(module: Module, node: ts.Node, depth: number): Place | null {
    const own = ts.isExpression(node) ? unwrap(node) : node;
    return ts.isIdentifier(own) ? this.top(module, own.text, depth + 1) : { module, node: own };
  }
  /* What a file exports under a name to one that takes all of it: `NAMES` for `names.NAMES`; null where it does not. */
  exportOf(module: Module, name: string, key: string): Place | null {
    const taken = module.imports.get(name);
    return taken && (taken.name === '*' || taken.name === WHOLE) ? this.exported(module, taken.from, key, 0) : null;
  }

  /* What each name of these files stands for, which of them export it, and which take another whole. It is gone through where it is first asked for. */
  private standing: { readonly named: ReadonlyMap<ts.Node, readonly Handle[]>; readonly exports: ReadonlyMap<ts.Node, readonly (readonly [Module, string])[]>; readonly wholes: ReadonlyMap<Module, readonly (readonly [Module, string])[]> } | null = null;
  private stand(): NonNullable<Modules['standing']> {
    const [named, exports, wholes] = [new Map<ts.Node, Handle[]>(), new Map<ts.Node, [Module, string][]>(), new Map<Module, [Module, string][]>()];
    this.byPath.forEach(module => {
      new Set([...module.locals.keys(), ...module.imports.keys()]).forEach(name => {
        const place = this.top(module, name);
        if (place) put(named, place.node, { module, name, where: module.declared.get(name)?.find(isAtTop), path: [] });
      });
      module.exports.forEach((node, name) => { const place = this.follow(module, node, 0); if (place) put(exports, place.node, [module, name]); });
      module.imports.forEach(({ from, name }, own) => {
        const other = name === '*' || name === WHOLE ? fileFrom(this.byPath, module.path, from) : undefined;
        if (other) put(wholes, other, [module, own]);
      });
    });
    return { named, exports, wholes };
  }
  /* Every way in which these files reach what stands at the top of one: `NAMES`, `names.NAMES`, `exports.NAMES`. */
  handles(node: ts.Node): readonly Handle[] {
    this.standing ??= this.stand();
    const { named, exports, wholes } = this.standing;
    const whereOf = ({ declared }: Module, name: string): ts.Node | undefined => declared.get(name)?.find(isAtTop);
    return [...named.get(node) ?? [], ...(exports.get(node) ?? []).flatMap(([module, name]): Handle[] => [{ module, name: 'exports', path: [name] }, { module, name: 'module', path: ['exports', name] },
      ...(wholes.get(module) ?? []).map(([by, own]) => ({ module: by, name: own, where: whereOf(by, own), path: [name] }))])];
  }
  private beyond: ReadonlySet<Module> | null = null;
  /* Whether a file that is not here takes something from one that is: what it does with it is not seen. */
  isTakenBeyond(module: Module): boolean {
    this.beyond ??= new Set(this.others.flatMap(({ path: by, imports }) => [...imports.values()].flatMap(({ from }) => fileFrom(this.byPath, by, from) ?? [])));
    return this.beyond.has(module);
  }
  private exported({ path: at }: Pick<Module, 'path'>, from: string, name: string, depth: number): Place | null {
    const other = fileFrom(this.byPath, at, from);
    const node = other?.exports.get(name === '*' ? WHOLE : name);
    return other && node ? this.follow(other, node, depth) : null;
  }
  /* What an expression names: `helper`, or `http.helper` of a file that is taken whole. */
  named(module: Module, expression: ts.Expression): Place | null {
    const node = unwrap(expression);
    if (ts.isIdentifier(node)) return this.value(module, node.text);
    const base = ts.isPropertyAccessExpression(node) ? unwrap(node.expression) : null;
    if (!base || !ts.isPropertyAccessExpression(node) || !ts.isIdentifier(base) || module.declared.get(base.text)?.length !== 1) return null;
    const imported = module.imports.get(base.text);
    if (imported && (imported.name === '*' || imported.name === WHOLE)) return this.exported(module, imported.from, node.name.text, 0);
    const object = module.locals.get(base.text);
    const own = object && ts.isExpression(object) ? unwrap(object) : null;
    if (!own || !ts.isObjectLiteralExpression(own) || this.mayChange(own)) return null;
    const found = own.properties.find(({ name }) => name && ts.isIdentifier(name) && name.text === node.name.text);
    return found ? { module, node: ts.isPropertyAssignment(found) ? unwrap(found.initializer) : found } : null;
  }
}
