/*
 * What a method is called on, written by what it is: the tracers know `collection.findOne(…)`, `axios.get(…)` and
 * `Archive.read(…)` by their names, and a program says `this.devices.findOne(…)` of a `Collection<Device>`, `this.http.get(…)`
 * of an `HttpService`, and `archive.read(…)` of an `Archive` that it is given.
 */
import ts from 'typescript';
import { MONGO_METHODS } from './uranus-ts-candidates.ts';
import type { Module, Modules } from './uranus-ts-modules.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { chainOf, each, edited, type Edit } from './uranus-ts-text.ts';

type Kind = 'collection' | 'axios';
const TYPES: ReadonlyMap<string, Kind> = new Map([['Collection', 'collection'], ['Model', 'collection'], ['MongoRepository', 'collection'], ['HttpService', 'axios'], ['AxiosInstance', 'axios']]);
const REQUESTS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'request']);
/* A program of a document database, where a method that only such a store has is called on it whatever its name is. */
const STORE = /['"](?:mongodb|mongoose|monk|@nestjs\/mongoose|@fastify\/mongodb)['"]/;
/* What other stores are asked with: `findOne({ where: … })`. */
const ELSEWHERE: ReadonlySet<string> = new Set(['where', 'include', 'attributes', 'select', 'relations']);

/* `db.collection("devices")`, `mongoose.model("Device", schema)`, `axios.create({ … })`. */
function madeOf(expression: ts.Expression | undefined): Kind | undefined {
  const call = expression && unwrap(expression);
  const called = call && ts.isCallExpression(call) ? chainOf(call.expression) ?? (ts.isPropertyAccessExpression(call.expression) ? { text: '', keys: [call.expression.name.text], root: '' } : null) : null;
  if (called?.text === 'axios.create') return 'axios';
  return /^(?:collection|model)$/.test(called?.keys.at(-1) ?? called?.root ?? '') ? 'collection' : undefined;
}
interface Names { readonly kinds: ReadonlyMap<string, Kind>; readonly types: ReadonlyMap<string, string> }
/* What each name of a file is, by its type or by what makes it: `private readonly devices: Collection<Device>`. */
function namesIn(source: ts.SourceFile): Names {
  const [kinds, types] = [new Map<string, Kind>(), new Map<string, string>()];
  each(source, node => {
    if (!(ts.isParameter(node) || ts.isPropertyDeclaration(node) || ts.isPropertySignature(node) || ts.isVariableDeclaration(node)) || !ts.isIdentifier(node.name)) return;
    const type = node.type && ts.isTypeReferenceNode(node.type) && ts.isIdentifier(node.type.typeName) ? node.type.typeName.text : undefined;
    const kind = (type === undefined ? undefined : TYPES.get(type)) ?? (ts.isPropertySignature(node) ? undefined : madeOf(node.initializer));
    if (kind) kinds.set(node.name.text, kind);
    else if (type !== undefined) types.set(node.name.text, type);
  });
  return { kinds, types };
}
const nameOf = (receiver: ts.Expression): string | undefined => {
  const node = unwrap(receiver);
  if (ts.isIdentifier(node)) return node.text;
  /* `this.http.axiosRef.post(…)`. */
  if (ts.isPropertyAccessExpression(node) && node.name.text === 'axiosRef') return nameOf(node.expression);
  return ts.isPropertyAccessExpression(node) && node.expression.kind === ts.SyntaxKind.ThisKeyword ? node.name.text : undefined;
};
const isFilter = (given: ts.Expression | undefined): boolean => {
  const node = given && unwrap(given);
  return node !== undefined && ts.isObjectLiteralExpression(node) && node.properties.length > 0 && !node.properties.some(({ name }) => name && ts.isIdentifier(name) && ELSEWHERE.has(name.text));
};
/* The filter of `aggregate([{ $match: filter }, …])`. */
function matched(given: ts.Expression | undefined): ts.Expression | undefined {
  const list = given && unwrap(given);
  const [first] = list && ts.isArrayLiteralExpression(list) ? list.elements : [];
  const stage = first && unwrap(first);
  const [only] = stage && ts.isObjectLiteralExpression(stage) ? stage.properties : [];
  return only && ts.isPropertyAssignment(only) && only.name.getText() === '$match' ? only.initializer : undefined;
}

export function receiversNamed(module: Module, modules: Modules): string {
  const { source } = module;
  const edits: Edit[] = [];
  const { kinds, types } = namesIn(source);
  const isStore = modules.has(STORE);
  each(source, node => {
    const called = ts.isCallExpression(node) ? unwrap(node.expression) : undefined;
    if (!called || !ts.isCallExpression(node) || !ts.isPropertyAccessExpression(called)) return;
    const [method, name] = [called.name.text, nameOf(called.expression)];
    if (name === undefined) return;
    const place = kinds.has(name) ? null : modules.value(module, name)?.node;
    const kind = kinds.get(name) ?? (place && ts.isExpression(place) ? madeOf(place) : undefined);
    const [first] = node.arguments;
    const filter = method === 'aggregate' && (kind === 'collection' || isStore) ? matched(first) : undefined;
    /* `{ name: { $eq: name } }` compares with what is given, whatever it is. */
    const asked = first && MONGO_METHODS.has(method) ? unwrap(first) : null;
    if (asked && ts.isObjectLiteralExpression(asked)) {
      asked.properties.forEach(field => {
        const compared = ts.isPropertyAssignment(field) ? unwrap(field.initializer) : null;
        const [only] = compared && ts.isObjectLiteralExpression(compared) ? compared.properties : [];
        if (only && ts.isPropertyAssignment(only) && only.name.getText(source) === '$eq') edits.push({ from: only.initializer.getStart(source), to: only.initializer.end, text: `String(${only.initializer.getText(source)})` });
      });
    }
    /* The tracer follows `this.archive.read(…)` by itself, and takes `Archive.find(…)` for a model of a database. */
    const type = kind || !ts.isIdentifier(unwrap(called.expression)) || MONGO_METHODS.has(method) ? undefined : types.get(name);
    const own = type === undefined ? null : modules.classOf(module, type);
    if (filter) edits.push({ from: node.getStart(source), to: filter.getStart(source), text: 'collection.find(' }, { from: filter.end, to: node.end, text: ')' });
    else if (own && type !== undefined && own.members.some(member => ts.isMethodDeclaration(member) && ts.isIdentifier(member.name) && member.name.text === method)) edits.push({ from: called.getStart(source), to: called.end, text: `${type}.${method}` });
    else if (kind === 'collection' ? MONGO_METHODS.has(method) : !kind && isStore && MONGO_METHODS.has(method) && isFilter(first)) edits.push({ from: called.getStart(source), to: called.end, text: `collection.${method}` });
    else if (kind === 'axios' && REQUESTS.has(method)) edits.push({ from: called.getStart(source), to: called.end, text: `axios.${method}` });
  });
  return edited(source.text, edits);
}
