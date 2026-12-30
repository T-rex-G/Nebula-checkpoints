/*
 * What a route's schema makes of what is sent.
 *
 * Fastify converts what a caller sends to the types of the route's schema, or refuses it, before the handler runs: where
 * `querystring` says that `lines` is an integer, `request.query.lines` is a number, and where `body` says that `code` is a
 * string, it is no object. A field that the schema names without a type stays what was sent.
 */
import ts from 'typescript';
import type { Module, Modules } from './uranus-ts-modules.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { chainOf, each, edited, type Edit } from './uranus-ts-text.ts';

const FASTIFY = /['"]fastify['"]/;
const ROUTES: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'route']);
const PARTS: readonly (readonly [string, string])[] = [['body', 'body'], ['querystring', 'query'], ['query', 'query'], ['params', 'params'], ['headers', 'headers']];

interface Shape { readonly node: ts.ObjectLiteralExpression; readonly module: Module }
/* What is left of a field: a number or one of the schema's own texts, or a text. */
type Left = 'fixed' | 'text';
/* The objects of a program's schemas: each is read once, however many routes have it. */
class Schemas {
  private readonly modules: Modules;
  private readonly fields = new Map<ts.Node, ReadonlyMap<string, ts.Expression>>();
  private readonly typed = new Map<ts.Node, ReadonlyMap<string, Left>>();
  constructor(modules: Modules) { this.modules = modules; }

  /* The object that an expression is, or names. */
  shape(expression: ts.Expression | undefined, module: Module): Shape | null {
    const node = expression && unwrap(expression);
    if (!node) return null;
    if (ts.isObjectLiteralExpression(node)) return { node, module };
    const place = ts.isIdentifier(node) || ts.isPropertyAccessExpression(node) ? this.modules.named(module, node) : null;
    return place && ts.isObjectLiteralExpression(place.node) ? { node: place.node, module: place.module } : null;
  }
  of({ node }: Shape): ReadonlyMap<string, ts.Expression> {
    const before = this.fields.get(node);
    if (before) return before;
    const found = new Map<string, ts.Expression>();
    node.properties.forEach(one => {
      if (!one.name || !(ts.isIdentifier(one.name) || ts.isStringLiteralLike(one.name))) return;
      if (ts.isPropertyAssignment(one)) found.set(one.name.text, one.initializer);
      if (ts.isShorthandPropertyAssignment(one)) found.set(one.name.text, one.name);
    });
    this.fields.set(node, found);
    return found;
  }
  inside(shape: Shape | null, name: string): Shape | null { return shape && this.shape(this.of(shape).get(name), shape.module); }
  /* What one part of a schema, `{ type: "object", properties: { … } }` or the properties alone, leaves of each field. */
  part(whole: Shape): ReadonlyMap<string, Left> {
    const fields = this.inside(whole, 'properties') ?? whole;
    const before = this.typed.get(fields.node);
    if (before) return before;
    const found = new Map<string, Left>();
    this.of(fields).forEach((_, name) => {
      const field = this.inside(fields, name);
      const rules = field && this.of(field);
      const type = rules?.get('type');
      const said = type && ts.isStringLiteralLike(unwrap(type)) ? unwrap(type).getText().slice(1, -1) : '';
      if (/^(?:integer|number|boolean)$/.test(said) || rules?.has('enum') || rules?.has('const')) found.set(name, 'fixed');
      else if (said === 'string') found.set(name, 'text');
    });
    this.typed.set(fields.node, found);
    return found;
  }
}

/* Each program's schemas, kept while its files are gone through. */
const known = new WeakMap<Modules, Schemas>();
export function schemasRead(module: Module, modules: Modules): string {
  const { source } = module;
  if (!modules.has(FASTIFY)) return source.text;
  const schemas = known.get(modules) ?? new Schemas(modules);
  known.set(modules, schemas);
  const edits: Edit[] = [];
  each(source, node => {
    const called = ts.isCallExpression(node) ? unwrap(node.expression) : undefined;
    if (!called || !ts.isCallExpression(node) || !ts.isPropertyAccessExpression(called) || !ROUTES.has(called.name.text)) return;
    const [options] = node.arguments.slice(0, 2).flatMap(one => schemas.shape(one, module) ?? []);
    const schema = options && schemas.inside(options, 'schema');
    const given = options && (schemas.of(options).get('handler') ?? node.arguments.at(-1));
    const handler = schema && given && (modules.named(module, given)?.node ?? unwrap(given));
    if (!schema || !handler || handler.getSourceFile() !== source || !ts.isFunctionLike(handler)) return;
    const [first] = handler.parameters;
    if (!first || !ts.isIdentifier(first.name)) return;
    const request = first.name.text;
    const parts = new Map(PARTS.flatMap(([name, channel]) => { const part = schemas.inside(schema, name); return part ? [[channel, schemas.part(part)] as const] : []; }));
    if (!parts.size) return;
    each(handler, one => {
      if (!ts.isPropertyAccessExpression(one) && !ts.isElementAccessExpression(one)) return;
      const chain = chainOf(one);
      const [channel = '', name = '', more] = chain?.root === request ? chain.keys : [];
      const left = more === undefined ? parts.get(channel)?.get(name) : undefined;
      if (chain && left) edits.push({ from: one.getStart(source), to: one.end, text: left === 'fixed' ? '1' : `String(${chain.text})` });
    });
  });
  return edited(source.text, edits);
}
