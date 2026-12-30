/*
 * Uranus: where a value comes from, and where it goes.
 *
 * A line rule can see `db.query(\`... ${id}\`)` and say a statement is built
 * from a variable. It cannot say whether `id` is a constant, a number the
 * code parsed, or the text of a request -- and those are the difference
 * between a style note and an injection. This module follows values:
 *
 *   sources   what a caller controls -- a request's body, query, route
 *             parameters, headers and cookies in Express, Fastify, Koa, Hono,
 *             Next.js route handlers and pages, server actions, SvelteKit,
 *             Remix, Supabase edge functions, Lambda, Flask, Django and
 *             FastAPI; the URL and messages in the browser; and a language
 *             model's reply, which is text somebody else's prompt shaped;
 *   steps     assignments, destructuring, string building, closures,
 *             callbacks, and the functions and methods of the repository a
 *             call names, in the same file or another, helper after helper;
 *   sanitisers the calls that make a value safe for its use -- a number
 *             parsed, a component encoded, a path reduced to its name, a
 *             schema's parse -- after which the value is no longer followed;
 *   checks    an `if` that tests the value before it is used: the flow is
 *             still reported, as something to confirm rather than a fact;
 *   sinks     the calls that turn text into an action: SQL, a shell, eval,
 *             an outbound request, the file system, a redirect, HTML, a
 *             template engine, a regular expression, a document database
 *             query, an object merge, a record written as it came.
 *
 * A flow is reported with its trace -- the file and line where the value
 * entered, each place it was carried, and the line that uses it -- and with
 * no text from any of them. The trace is what makes a finding checkable by a
 * person in a minute rather than argued about: it names the exact lines.
 *
 * It is not a compiler. It reads tokens, not types, and follows a call to
 * the function its name resolves to, not every function it could be. What it cannot see it does not claim:
 * a flow it could not finish is not a finding, and the audit's coverage says
 * which languages were followed and which were only pattern-checked.
 */

import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { getHeapStatistics } from 'node:v8';
import { MONGO_METHODS, OURS, SITE, mayContainSemanticSink } from './uranus-ts-candidates.ts';
import type * as Semantic from './uranus-ts-analysis.ts';
import { lexJs, lexPython, matching, partners, splitArgs, opensWith } from './uranus-lex.ts';
import type { LogicalLine, PlainToken, TemplateToken, Token } from './uranus-lex.ts';
import { RE_EXPORT, afterSemicolon, at, bindingNames, lastOf, statementEnd, expressionEnd, functionAt, isPunc, isStr, isWord, jsExports, jsFunctions, jsImports, parameters, pyFunctions, pyImports, readChain, skipType } from './uranus-shape.ts';
import type { Binding, CallStep, Chain, FnInfo, FunctionEntry as ShapeEntry, ImportEntry, JsBindings, TaggedStep, Tokens } from './uranus-shape.ts';
import { fileRoutes, jsRoutes, safeRoute } from './uranus-routes.ts';
import { analyseCFamily, CFAMILY_FILE } from './uranus-cfamily.ts';
import { Scope, merge, type Value, type FlowValue, type Guard } from './uranus-scope.ts';
import { A_TEXT, BYTES, CONTRACTS, SAFE, htmlTextPieces, isAllowListReplace, isPutBack, jsExportTransform, jsIntrinsic, jsTransformName, noteReturn, returnedThrough, sanitised, sanitising, undoesEscape, type Returned, type Sanitising } from './uranus-sanitise.ts';
import type { CFamilyReading, Flow, Step } from './uranus-cfamily.ts';
import { expressPolicyTie, type Route, type RouteUse } from './uranus-surface.ts';

/* ---- Types ------------------------------------------------------------------------ */

type Severity = 'critical' | 'serious' | 'warning';
export type FlowSinkKind = 'sql' | 'command' | 'code' | 'ssrf' | 'path' | 'redirect' | 'dom' | 'html' | 'template' | 'regex' | 'nosql' | 'merge' | 'mass' | 'deserialize' | 'xxe' | 'prompt';
interface SinkSpec {
  readonly rule: string;
  readonly severity: Severity;
  readonly label: string;
}
interface TaintExtra {
  readonly weak?: boolean | undefined;
  readonly whole?: boolean | undefined;
  readonly param?: number;
  readonly note?: string;
}
interface Resolved {
  readonly module: string | null;
  readonly name: string;
  readonly path: string[];
  readonly root: string;
}
/* Which names, in the function being walked, are the request, the response and the other carriers of a caller's input. */
interface Roles {
  request: Set<string>;
  response: Set<string>;
  honoCtx: Set<string>;
  params: Set<string>;
  context: Set<string>;
  urlNames: Set<string>;
  message: string | null;
  lambda: boolean;
}
interface HandlerRoles extends Roles {
  actionArgs: boolean;
}
interface PyRoles {
  request: Set<string>;
  lambda: string | null;
}
/* What is done in one arm of a test, up to which line. */
interface Arm {
  readonly scope: Scope;
  readonly end: number;
}
/* An endpoint the tracer finds, with where its handler's body lies once the walk reaches it. */
export interface FlowRoute extends Route {
  route: string | null;
  middleware: string[];
  bodyStart?: number | null;
  bodyEnd?: number | null;
  bodyStartLine?: number;
  bodyEndLine?: number;
  view?: boolean;
  handlerName?: string;
}
export type HintKind = 'route' | 'next-route' | 'kit' | 'action' | 'message' | 'lambda';
/* What is known of a function before the walk reaches it: the kind of handler it is, and its endpoint. */
export interface Hint {
  readonly kind: HintKind;
  readonly route?: FlowRoute | null;
}
interface SummarySink {
  readonly callOffset?: number;
  readonly kind: FlowSinkKind;
  readonly param: number;
  readonly path: string;
  readonly line: number;
  readonly steps: Step[];
  readonly guarded: Guard | null;
  /* The parameter is a statement handed to the database as it came: a flow only once a caller builds that statement from a value. */
  readonly statement?: boolean;
  readonly uncertainHtml?: boolean;
  /* The function gives the text back from how it was written before it uses it: whatever its caller knew of it is gone. */
  readonly undone?: boolean;
}
/* What a function's parameters reach: the sinks each one ends in, and the positions it returns. */
interface Summary {
  readonly sinks: SummarySink[];
  readonly returns: Set<number>;
  readonly returned: Map<number, Returned<Guard>>;
  readonly fn: FnInfo | undefined;
  readonly name: string;
  readonly line: number | undefined;
  /* How many leading parameters no caller writes: a Python method's instance. */
  readonly shift: number;
}
type FunctionEntry = ShapeEntry<Summary>;
/* A name a check settled, and the lines over which it holds. */
interface SettledName {
  readonly name: string;
  readonly from: number;
  readonly to: number;
}
export interface Settled extends SettledName {
  readonly path: string;
}
type FlowBlocker = { readonly reason: 'guarded' | 'unverified-transform'; readonly path: string; readonly line: number } | { readonly reason: 'weak-source' | 'conditional' | Semantic.SemanticReason } | { readonly reason: FlowSinkKind };
/* A flow from a caller's input to a sink, as the JavaScript and Python walk reports it. */
export interface FlowRecord {
  readonly rule: string;
  readonly kind: FlowSinkKind;
  readonly severity: Severity;
  readonly path: string;
  readonly line: number;
  readonly source: string;
  readonly verdict: 'confirmed' | 'needs-validation';
  readonly blocker: FlowBlocker | null;
  readonly trace: Step[];
  readonly viaHelper: 'function' | 'file' | null;
}
interface ContextBase {
  readonly path: string;
  readonly program: Program;
  readonly imports: Map<string, ImportEntry>;
  readonly functions: Map<string, FunctionEntry>;
  readonly exportsMap: Map<string, string>;
  readonly aliases: Map<string, string>;
  bindings?: JsBindings;
  flows: FlowRecord[];
  routes: FlowRoute[];
  serverActions: boolean;
  readonly client: unknown;
  readonly text: string;
  handlerHints: Map<number, Hint>;
  namedHandlers: Map<string, Hint>;
  uses?: RouteUse[];
  settled?: SettledName[];
  nesting?: number;
  tooDeep?: boolean;
  flowsTruncated?: boolean;
}
interface JsContext extends ContextBase {
  readonly language: 'javascript';
  readonly tokens: Token[];
}
interface PyContext extends ContextBase {
  readonly language: 'python';
  readonly lines: LogicalLine[];
}
export type FileContext = JsContext | PyContext;
type Mode = 'summary' | 'flow';
interface Lead {
  readonly literal: string | null;
  readonly value: Value;
}
interface Found {
  readonly kind: string;
  readonly whole?: boolean;
  readonly weak?: boolean;
}
interface CallResult {
  readonly value: Value;
  readonly stop?: boolean;
}
/* A file as the audit hands it over; only one with its text is traced. */
export interface FlowFile {
  readonly path: string;
  readonly text?: unknown;
  readonly client?: unknown;
  /* What each test of a list proves is written into its text (uranus-trace.ts): one that is found here proves nothing more. */
  readonly isDecided?: boolean;
}
interface ReadableFile extends FlowFile {
  readonly text: string;
}

/* A lookup table read by names from the code: no inherited keys, so `toString` or `constructor` finds nothing. */
function frozenTable<T extends object>(entries: T): Readonly<T> {
  return Object.freeze(Object.assign(Object.create(null), entries));
}
function table<T>(entries: Readonly<Record<string, T>>): Readonly<Record<string, T>> {
  return frozenTable(entries);
}
function entryOf<T>(lookup: Readonly<Record<string, T>>, key: string | undefined): T | undefined {
  return key === undefined ? undefined : lookup[key];
}

const MAX_STEPS = 6;
const MAX_FLOWS_PER_FILE = 40;
/*
 * How deep one expression may sit inside others -- a call in an argument of a
 * call, a function in a function -- before what lies deeper is left unknown.
 * Real code stays within a few dozen; a crafted file of a hundred thousand
 * nested calls would otherwise be walked level by level until the stack gave
 * out, and the whole file with it.
 */
const MAX_NESTING = 100;
const SQL_WORDS = /\b(SELECT|INSERT|UPDATE|DELETE|MERGE|UPSERT|REPLACE\s+INTO|CREATE|DROP|ALTER|TRUNCATE|WHERE|VALUES|FROM\s+\w)/i;
const HTML_TEXT = /<\s*[a-zA-Z!/]/;
const ABSOLUTE_PREFIX = /^\s*[a-z][a-z0-9+.-]*:\/\/[^/${}\s]+\//i;
const LOCAL_PATH_PREFIX = /^\s*\/(?![/\\])/;

/* ---- Taint -------------------------------------------------------------- */

/*
 * A tainted value: what kind of input it is, where it entered, how it
 * travelled, and a few facts about how it was built that decide whether a
 * given sink is dangerous -- a string that reads as SQL or HTML, a value
 * that is the whole request body, a value that leads a URL.
 */
function taint(kind: string, path: string, line: number, extra: TaintExtra = {}): FlowValue {
  return {
    kind,
    weak: Boolean(extra.weak),
    whole: Boolean(extra.whole),
    param: extra.param !== undefined && Number.isInteger(extra.param) ? extra.param : null,
    sql: false,
    html: false,
    built: false,
    guarded: null,
    cleared: null,
    steps: [{ path, line, role: 'entrypoint', note: extra.note || `${kind} enters here` }]
  };
}
function extend(value: FlowValue, path: string, line: number, note: string): FlowValue;
function extend(value: Value | undefined, path: string, line: number, note: string): Value;
function extend(value: Value | undefined, path: string, line: number, note: string): Value {
  if (!value) return null;
  const last = value.steps[value.steps.length - 1];
  const steps: Step[] = last && last.path === path && last.line === line ? value.steps : [...value.steps, { path, line, role: 'propagation', note }];
  return { ...value, steps: steps.slice(0, MAX_STEPS) };
}
/*
 * Containers. A value stored in an object, a dict, a list, a Map or a Set
 * goes on in it: `o.k = v`, `o['k'] = v`, `list.push(v)`, `d.append(v)`,
 * `m.set('k', v)`. What is stored under a key written in the code is kept
 * under that key as well, so reading `o['a']` after `o['b'] = v` reads only
 * what was put in `a`; any other read -- a computed key, the whole container,
 * an element popped -- reads everything it holds.
 */
const ADDS_TO_CONTAINER = /^(push|unshift|append|appendleft|insert|extend|add|update|setdefault|set|put)$/;
/* The key of `o.k`, `o['k']`, `o["k"]` read off a chain or a target, or null where it is computed. */
function keyOf(target: Tokens): string | null {
  if (target.length === 3 && isPunc(target[1], '.') && target[2]?.t === 'id') return target[2].v;
  if (target.length === 4 && isPunc(target[1], '[') && isStr(target[2]) && isPunc(target[3], ']')) return target[2].v;
  return null;
}

/* ---- Sources ------------------------------------------------------------- */

const REQUEST_FIELDS = table<string>({
  body: 'request body', query: 'query string', params: 'route parameter', headers: 'request header',
  cookies: 'cookie', signedCookies: 'cookie', files: 'uploaded file', file: 'uploaded file', rawBody: 'request body',
  url: 'request URL', originalUrl: 'request URL', path: 'request path', hostname: 'request host', host: 'request host',
  queryStringParameters: 'query string', pathParameters: 'route parameter', multiValueQueryStringParameters: 'query string'
});
const REQUEST_BODY_CALLS = new Set(['json', 'formData', 'text', 'arrayBuffer', 'blob', 'parseBody']);
const HONO_CALLS = table<string>({ query: 'query string', queries: 'query string', param: 'route parameter', header: 'request header', json: 'request body', parseBody: 'request body', formData: 'request body', text: 'request body' });
const PY_REQUEST_FIELDS = table<string>({
  args: 'query string', form: 'request body', values: 'request body', json: 'request body', get_json: 'request body',
  data: 'request body', get_data: 'request body', files: 'uploaded file', cookies: 'cookie', headers: 'request header', GET: 'query string',
  POST: 'request body', body: 'request body', query_params: 'query string', path_params: 'route parameter',
  COOKIES: 'cookie', FILES: 'uploaded file', META: 'request header', stream: 'request body', url: 'request URL',
  full_path: 'request URL', path: 'request path', query_string: 'query string', referrer: 'request header', user_agent: 'request header'
});
const BROWSER_LOCATION = /^(window\.|document\.|self\.|globalThis\.)?location\.(search|hash|href|pathname)$|^document\.(URL|documentURI|referrer|baseURI)$|^window\.name$/;

/* ---- Sinks -------------------------------------------------------------------- */

/*
 * Sink kinds, the rule each reports under, and how bad a confirmed flow is.
 * A flow into a sink from a model's reply is AI-001 whatever the sink, since
 * the fix is the same: the reply is data, never code or markup.
 */
export const SINKS = frozenTable<Record<FlowSinkKind, SinkSpec>>({
  sql: { rule: 'SEC-001', severity: 'critical', label: 'a SQL statement' },
  command: { rule: 'SEC-011', severity: 'critical', label: 'a shell command' },
  code: { rule: 'SEC-010', severity: 'critical', label: 'code that is executed' },
  ssrf: { rule: 'SEC-021', severity: 'serious', label: 'an outbound request' },
  path: { rule: 'SEC-022', severity: 'serious', label: 'a file path' },
  redirect: { rule: 'SEC-020', severity: 'warning', label: 'a redirect' },
  dom: { rule: 'SEC-002', severity: 'serious', label: 'the page’s HTML' },
  html: { rule: 'SEC-033', severity: 'serious', label: 'an HTML response' },
  template: { rule: 'SEC-030', severity: 'critical', label: 'a server-side template' },
  regex: { rule: 'SEC-026', severity: 'warning', label: 'a regular expression' },
  nosql: { rule: 'SEC-029', severity: 'serious', label: 'a database query object' },
  merge: { rule: 'SEC-027', severity: 'serious', label: 'an object merge' },
  mass: { rule: 'SEC-028', severity: 'serious', label: 'a record written as it arrived' },
  deserialize: { rule: 'SEC-024', severity: 'critical', label: 'a deserializer' },
  xxe: { rule: 'SEC-034', severity: 'serious', label: 'an XML parser that resolves external entities' },
  prompt: { rule: 'AI-002', severity: 'warning', label: 'a model’s instructions' }
});
const MODEL_SINK_SEVERITY = frozenTable<Partial<Record<FlowSinkKind, Severity>>>({ code: 'critical', command: 'critical', sql: 'serious', dom: 'serious', html: 'serious', template: 'critical', deserialize: 'critical', path: 'serious', ssrf: 'serious' });
/* Sinks whose danger depends on facts the code does not show: always something to confirm. */
const JUDGEMENT_SINKS: ReadonlySet<FlowSinkKind> = new Set<FlowSinkKind>(['nosql', 'merge', 'mass', 'prompt']);

const CHILD_PROCESS = /^(node:)?child_process$/;
const FS_MODULE = /^(node:)?fs(\/promises)?$|^fs-extra$/;
const DB_OBJECT = /^(db|pool|client|conn|connection|knex|sequelize|sql|database|pg|mysql|sqlite|tx|trx|cursor|con|session|engine|prisma|supabase|query|dbClient|pgClient|mysqlClient|repo|repository|em|manager|dataSource|queryRunner)$/i;
const MASS_METHODS = new Set(['create', 'insert', 'insertMany', 'insertOne', 'update', 'upsert', 'updateOne', 'save', 'build', 'findByIdAndUpdate', 'findOneAndUpdate', 'createMany', 'bulkCreate', 'insert_one', 'insert_many']);
const MERGE_CALLS = /^(merge|mergeWith|defaultsDeep|deepMerge|deepmerge|mergeDeep|extend|assignDeep|set|setWith|unset)$/;
const HTTP_CLIENT_ROOTS = /^(axios|got|needle|superagent|undici|ky|ofetch|\$fetch|http|https)$/;
const MODEL_CHAINS = /(chat\.completions\.create|completions\.create|responses\.create|messages\.create|generate_content|generateContent|ChatCompletion\.create|Completion\.create)$/;
const MODEL_ROOTS = /^(openai|anthropic|client|ai|llm|model|chain|groq|mistral|cohere|genai|gemini|together|replicate|ollama|bedrock|chat|agent|oai|claude)$/i;
const VERCEL_AI = new Set(['generateText', 'streamText', 'generateObject', 'streamObject']);

/* NestJS parameter decorators and what each hands the method. */
const NEST_SOURCES = table<string>({ Body: 'request body', Query: 'query string', Param: 'route parameter', Headers: 'request header', UploadedFile: 'uploaded file', Cookies: 'cookie' });
const EMPTY_ROLES: Roles = Object.freeze<Roles>({ request: new Set(), response: new Set(), honoCtx: new Set(), params: new Set(), context: new Set(), urlNames: new Set(), message: null, lambda: false });
/* Object keys under which a whole request body becomes a stored record. */
const WRITE_KEYS = /^(data|values|set|\$set|attributes|fields|update|doc|document|record|row|payload|input)$/;
/* new Model(req.body) */
const MASS_CONSTRUCT = /^[A-Z][A-Za-z0-9]*$/;
/* Free functions whose result does not carry their argument. */
/* Methods that run their callback over the value they are called on: a promise's result, a list's items. */
const HANDS_ON = /^(then|map|forEach|filter|flatMap|some|every|find|findIndex)$/;
const NON_CARRYING = /^(require|setTimeout|setInterval|clearTimeout|clearInterval|log|emit|next|resolve|reject|done|cb|callback|push|json|status|alert|confirm|t|i18n|translate|track|captureException|notFound|Boolean|Number|isNaN|isFinite|String\.raw)$/;
/* Methods that pass their argument through, reshaped. */
const CARRYING_METHOD = /^(join|resolve|normalize|format|concat|from|stringify|parse|decodeURIComponent|decodeURI|toString|trim|trimStart|trimEnd|toLowerCase|toUpperCase|slice|substring|substr|replace|replaceAll|split|padStart|padEnd|entries|values|keys|fromEntries|at|flat|map|filter|find|reduce|assign)$/;

/* A test on a value: an allow-list, a comparison, a validator. */
const CHECK_TEXT = /\b(includes|has|startsWith|endsWith|test|match|indexOf|isValid\w*|validate\w*|allow\w*|whitelist|safe\w*|isAbsolute|relative|normalize|isInteger|isSafeInteger|isUUID|isEmail|isURL|matches|contains|in)\b|===|!==|==|!=/;
/* A lookup in a fixed set: ALLOWED.has(x), allowedHosts.includes(x), x in ALLOWED. */
/* Checks that settle a value's shape outright: an integer, a UUID, a whole-string pattern. */
const STRONG_CHECK = /\bNumber\s*\.\s*(isInteger|isSafeInteger)\s*\(|\b(isUUID|isUuid|uuidValidate|isInt|isNumeric|isMongoId)\s*\(|\/\^[^/]*\$\/[a-z]*\s*\.\s*test\s*\(/;
const ALLOW_LIST = /\b([A-Z][A-Z0-9_]{2,}|\w*(allow|whitelist|permitted|trusted|safe|valid)\w*)\s*\.\s*(has|includes)\s*\(|\bin\s+([A-Z][A-Z0-9_]{2,}|\w*(allow|whitelist|permitted|trusted)\w*)\b/i;


/* What a caller sends as more than text: `{"name": {"$ne": null}}`, `?name[$ne]=`. A route's parameter and a header are text. */
const MAY_BE_RECORD = /^(?:request body|query string)$/;
/* Past a call a value is no longer the record that was sent: a filter of a database takes it for a text. */
const asText = (value: FlowValue): FlowValue => ({ ...value, cleared: new Set<FlowSinkKind>([...value.cleared ?? [], 'nosql']) });

/* Every string literal and template text in a token range, joined: how a sink's argument reads. */
function literalText(tokens: Tokens): string {
  let out = '';
  for (const token of tokens) {
    if (token.t === 'str') out += `${token.v} `;
    else if (token.t === 'tpl') out += `${token.parts.join(' ')} `;
  }
  return out;
}
/* The literal text an argument opens with, before any value is spliced in. */
function leadingLiteral(tokens: Tokens): string | null {
  const first = tokens.find(token => !(token.t === 'punc' && token.v === '('));
  if (!first) return null;
  if (first.t === 'str') return first.v;
  if (first.t === 'tpl') return first.parts[0] ?? null;
  return null;
}

/* ---- The analysis of one file ------------------------------------------------ */

/*
 * One file's context: its path, what it imports, which of its functions are
 * request handlers, and where results go. `mode` is 'summary' when a function
 * is being read to learn what its parameters reach, and 'flow' when real
 * sources are followed; only 'flow' reports.
 */
function fileContext(file: ReadableFile, program: Program): ContextBase {
  return {
    path: file.path,
    program,
    imports: new Map(),
    functions: new Map(),
    aliases: new Map(),
    exportsMap: new Map(),
    flows: [],
    routes: [],
    serverActions: false,
    client: file.client,
    text: file.text,
    handlerHints: new Map(),
    namedHandlers: new Map()
  };
}

/* ---- JavaScript: the walker ---------------------------------------------------------- */

/*
 * What the current function knows about its own parameters: which name is
 * the request, which the response, and whether its parameters are values a
 * caller controls (a server action's arguments).
 */
function handlerRoles(fn: FnInfo, hint: Hint | null): HandlerRoles {
  const roles: HandlerRoles = { request: new Set(), response: new Set(), honoCtx: new Set(), params: new Set(), urlNames: new Set(), actionArgs: false, message: null, lambda: false, context: new Set() };
  const names = fn.params.map(param => (param.length === 1 && param[0] && !param[0].key ? param[0].name : null));
  const destructured = fn.params.map(param => (param[0] && param[0].key !== null ? param : null));
  if (hint && hint.kind === 'route') {
    if (names[0]) roles.request.add(names[0]);
    if (names[1]) roles.response.add(names[1]);
    if (names[0] && /^(c|ctx|context)$/.test(names[0])) roles.honoCtx.add(names[0]);
  }
  if (hint && hint.kind === 'next-route') {
    if (names[0]) roles.request.add(names[0]);
    if (names[1]) roles.context.add(names[1]);
    if (destructured[1]) for (const binding of destructured[1]) if (binding.key === 'params') roles.params.add(binding.name);
  }
  if (hint && hint.kind === 'kit') {
    /* SvelteKit, Remix and React Router: ({ request, params, url, cookies }) */
    for (const binding of destructured[0] || []) {
      if (binding.key === 'request') roles.request.add(binding.name);
      if (binding.key === 'params') roles.params.add(binding.name);
      if (binding.key === 'url') roles.urlNames.add(binding.name);
    }
    if (names[0]) roles.context.add(names[0]);
  }
  if (hint && hint.kind === 'action') roles.actionArgs = true;
  if (hint && hint.kind === 'message' && names[0]) roles.message = names[0];
  if (hint && hint.kind === 'lambda' && names[0]) { roles.request.add(names[0]); roles.lambda = true; }
  /* By name, anywhere: (req, res), (request, reply), Koa's ctx. */
  names.forEach((name, position) => {
    if (!name) return;
    if (/^(req|request)$/.test(name)) roles.request.add(name);
    if (/^(res|response|reply)$/.test(name) && position > 0) roles.response.add(name);
    if (name === 'ctx' && position === 0) { roles.request.add(name); roles.honoCtx.add(name); }
  });
  return roles;
}

/*
 * Resolve what a callee is: the module it came from and the name it has
 * there, so `exec` imported from child_process and `db.exec` are told apart.
 */
function resolveCallee(segments: readonly string[], ctx: FileContext): Resolved {
  const root = segments[0] ?? '';
  const imported = ctx.imports.get(root);
  if (imported) {
    const rest = segments.slice(1);
    if (imported.name === '*' || imported.name === 'default') return { module: imported.module, name: rest.length ? lastOf(rest) : imported.name, path: rest, root };
    return { module: imported.module, name: rest.length ? lastOf(rest) : imported.name, path: [imported.name, ...rest], root };
  }
  return { module: null, name: lastOf(segments), path: segments.slice(1), root };
}

/* ---- The evaluation of expressions -------------------------------------------------- */

/*
 * The walker. One instance per file per mode; it walks a token range with a
 * scope, evaluates each expression for taint, reports sinks, and descends
 * into nested functions with a child scope so closures see their parents.
 */
class JsWalker {
  tokens: Tokens;
  readonly ctx: FileContext;
  readonly mode: Mode;
  readonly program: Program;
  summaryOf: Summary | null;
  /* A value about to be handed to the callback that starts at this token: p.then(v => ...), list.map(item => ...). */
  handed: { readonly at: number; readonly value: FlowValue } | null = null;
  sub: boolean;
  pyRoles: PyRoles | undefined;
  inRoute: boolean | undefined;
  /* A Flask view: a string it returns is served as text/html. */
  plainIsHtml = false;
  /* how far a check made in the function being walked holds: its last line */
  bodyEndLine: number | undefined;
  constructor(tokens: Tokens, ctx: FileContext, mode: Mode, program: Program) {
    this.tokens = tokens;
    this.ctx = ctx;
    this.mode = mode;
    this.program = program;
    this.summaryOf = null;
    this.sub = false;
  }

  /* A walker over a template's interpolation: the same file, scope and mode, another token list. */
  child(tokens: Tokens): JsWalker {
    const walker = new JsWalker(tokens, this.ctx, this.mode, this.program);
    walker.summaryOf = this.summaryOf;
    walker.sub = true;
    walker.pyRoles = this.pyRoles;
    walker.inRoute = this.inRoute;
    return walker;
  }

  /* ---- statements ---- */
  walk(start: number, end: number, scope: Scope, roles: Roles | null): void {
    const tokens = this.tokens;
    /* An earlier call also sees the block's later declarations. Restrict this
     * pass to contract/import names and jump over nested expressions and scopes. */
    for (let at = start; at < end; at += 1) {
      const token = tokens[at];
      if (isWord(token, 'const') || isWord(token, 'let') || isWord(token, 'var') || isWord(token, 'class') || isWord(token, 'function')) {
        const first = tokens[at + 1];
        const destructured = isPunc(first, '{') || isPunc(first, '[');
        const names = destructured ? bindingNames(tokens.slice(at + 1, matching(tokens, at + 1) + 1)) : first?.t === 'id' ? [{ name: first.v }] : [];
        for (const { name } of names) if (jsTransformName(name) || this.ctx.imports.has(name) || name === 'Math' || name === 'require') {
          scope.declare(name, null, isWord(token, 'function') ? first : undefined);
        }
      }
      if (isPunc(token, '(') || isPunc(token, '[') || isPunc(token, '{')) at = matching(tokens, at);
    }
    let index = start;
    let guard = 0;
    while (index < end) {
      if ((guard += 1) > 200000) break;
      const token = tokens[index];
      if (!token) break;
      if (isWord(token, 'import') && !isPunc(tokens[index + 1], '(') && !isPunc(tokens[index + 1], '.')) {
        index = statementEnd(tokens, index, end);
        continue;
      }
      if (isWord(token, 'const') || isWord(token, 'let') || isWord(token, 'var')) {
        index = this.declaration(index + 1, end, scope, roles);
        continue;
      }
      if (isWord(token, 'return') || isWord(token, 'throw')) {
        const stop = expressionEnd(tokens, index + 1, end, false);
        const value = stop > index + 1 ? this.expression(index + 1, stop, scope, roles) : null;
        if (isWord(token, 'return')) noteReturn(this.summaryOf, value);
        index = afterSemicolon(tokens, stop);
        continue;
      }
      if ((isWord(token, 'if') || isWord(token, 'while') || isWord(token, 'switch')) && isPunc(tokens[index + 1], '(')) {
        const close = matching(tokens, index + 1);
        if (!isWord(token, 'switch')) this.guard(index + 2, close, scope);
        this.expression(index + 2, close, scope, roles);
        if (isWord(token, 'switch') && isPunc(tokens[close + 1], '{')) index = this.caseArms(close + 1, scope, roles);
        else if (isWord(token, 'if')) index = this.ifArms(close + 1, end, scope, roles);
        else index = this.arm(close + 1, statementEnd(tokens, close + 1, end), scope, roles, null);
        continue;
      }
      if (isWord(token, 'for') && (isPunc(tokens[index + 1], '(') || (isWord(tokens[index + 1], 'await') && isPunc(tokens[index + 2], '(')))) {
        const open = isPunc(tokens[index + 1], '(') ? index + 1 : index + 2;
        const close = matching(tokens, open);
        /* for (const x of list): x carries what the list carries. */
        let ofAt = -1;
        for (let cursor = open + 1; cursor < close; cursor += 1) if (isWord(tokens[cursor], 'of') || isWord(tokens[cursor], 'in')) { ofAt = cursor; break; }
        if (ofAt > 0) {
          let head = open + 1;
          if (['const', 'let', 'var'].includes(at(tokens, head).v)) head += 1;
          const names = bindingNames(tokens.slice(head, ofAt));
          const value = this.expression(ofAt + 1, close, scope, roles);
          for (const binding of names) scope.declare(binding.name, value && extend(value, this.ctx.path, at(tokens, head).line, 'taken from a list in a loop'));
        } else {
          this.walk(open + 1, close, scope, roles);
        }
        index = this.arm(close + 1, statementEnd(tokens, close + 1, end), scope, roles, null);
        continue;
      }
      if (isWord(token, 'catch') && (isPunc(tokens[index + 1], '(') || isPunc(tokens[index + 1], '{'))) {
        const close = isPunc(tokens[index + 1], '(') ? matching(tokens, index + 1) : index;
        const caught = bindingNames(tokens.slice(index + 2, close)).map(binding => binding.name);
        index = this.arm(close + 1, statementEnd(tokens, close + 1, end), scope, roles, caught);
        continue;
      }
      if (isWord(token, 'class')) {
        let cursor = index + 1;
        while (cursor < end && !isPunc(tokens[cursor], '{')) cursor += 1;
        if (cursor >= end) { index = cursor; continue; }
        const close = matching(tokens, cursor);
        this.walk(cursor + 1, close, new Scope(scope), roles);
        index = close + 1;
        continue;
      }
      /* Decorators on a class member: skip the @Name(...) and keep going. */
      if (isPunc(token, '@') && tokens[index + 1]?.t === 'id') {
        let cursor = index + 2;
        while (isPunc(tokens[cursor], '.') && tokens[cursor + 1]) cursor += 2;
        if (isPunc(tokens[cursor], '(')) cursor = matching(tokens, cursor) + 1;
        index = cursor;
        continue;
      }
      const fn = functionAt(tokens, index, end);
      if (fn && (fn.name || fn.method)) {
        if (fn.name && isWord(token, 'function')) scope.declare(fn.name, null, tokens[index + 1]);
        this.enterFunction(fn, scope, roles, fn.name);
        index = fn.next;
        continue;
      }
      if (isPunc(token, '{')) {
        const close = matching(tokens, index);
        this.walk(index + 1, close, new Scope(scope), roles);
        index = close + 1;
        continue;
      }
      if (token.t === 'punc' && [';', ',', ')', '}', ']', ':'].includes(token.v)) { index += 1; continue; }
      if (token.t === 'kw' && ['else', 'try', 'finally', 'do', 'export', 'default', 'case', 'break', 'continue', 'async'].includes(token.v)) { index += 1; continue; }
      const stop = expressionEnd(tokens, index, end, false);
      if (stop <= index) { index += 1; continue; }
      this.statement(index, stop, scope, roles);
      index = afterSemicolon(tokens, stop);
    }
  }

  /* What a name holds, or what one of its keys holds where something was stored under it. */
  held(scope: Scope, segments: readonly string[]): Value {
    const [name, key] = segments;
    if (name === undefined) return null;
    const field = key !== undefined && key !== '[]' ? scope.field(name, key) : undefined;
    return field !== undefined ? field : scope.lookup(name) ?? null;
  }

  /* `value` stored in the container `name`, under `key` when the code names it; only a container this function holds. */
  store(scope: Scope, name: string, key: string | null, value: Value, line: number): void {
    if (scope.lookup(name) === undefined) return;
    const kept = value && extend({ ...value, whole: false, wholeInside: null }, this.ctx.path, line, 'stored in a container');
    scope.setField(name, key, kept, true);
  }

  /*
   * `{ label: 'Search', term }` or `{'label': 'Search'}` given to a name: each
   * literal key a field of it, so a read of one key finds what that key holds
   * and not what another does. A spread or a computed key leaves the rest
   * to the container as a whole.
   */
  literalFields(name: string, start: number, stop: number, scope: Scope, roles: Roles | null, stringKeys: boolean): void {
    const tokens = this.tokens;
    if (!isPunc(tokens[start], '{') || matching(tokens, start) !== stop - 1) return;
    const fields = new Map<string, Value>();
    let index = start + 1;
    while (index < stop - 1) {
      const key = tokens[index];
      if (!key || !(isStr(key) || (!stringKeys && key.t === 'id'))) return;
      let end = index + 1;
      for (let depth = 0; end < stop - 1; end += 1) {
        const token = at(tokens, end);
        if (token.t === 'punc' && '([{'.includes(token.v)) depth += 1;
        else if (token.t === 'punc' && ')]}'.includes(token.v)) depth -= 1;
        else if (depth === 0 && isPunc(token, ',')) break;
      }
      if (isPunc(tokens[index + 1], ':')) fields.set(String(key.v), this.expression(index + 2, end, scope, roles));
      else if (end === index + 1 && key.t === 'id') fields.set(key.v, scope.lookup(key.v) ?? null);
      else return;
      index = end + 1;
    }
    for (const [key, value] of fields) scope.setField(name, key, value, false);
  }

  /* `list.push(v)`, `d.append(v)`, `m.set(k, v)`: what the call puts in its receiver; `m.get('k')`: what was put under that key. */
  container(segments: readonly string[], call: CallStep, args: readonly Value[], scope: Scope, roles: Roles | null, line: number): CallResult | null {
    const [name, method] = segments;
    if (segments.length !== 2 || name === undefined || method === undefined || scope.lookup(name) === undefined) return null;
    if (roles && (roles.request.has(name) || roles.response.has(name))) return null;
    /* The key is every literal argument before the value: m.set('k', v), conf.set('section', 'k', v), m.get('k'), conf.get('section', 'k'). */
    const literals = (from: readonly Token[][]): string | null => (from.length && from.every(arg => arg.length === 1 && isStr(arg[0])) ? from.map(arg => String(arg[0]?.v)).join('\u0000') : null);
    if (method === 'get') {
      for (const key of [literals(call.args), literals(call.args.slice(0, 1))]) {
        const field = key === null ? undefined : scope.field(name, key);
        if (field !== undefined) return { value: field };
      }
      return null;
    }
    if (!ADDS_TO_CONTAINER.test(method)) return null;
    const keyed = /^(set|put|setdefault)$/.test(method) && args.length >= 2;
    const stored = keyed ? args[args.length - 1] ?? null : args.reduce<Value>((all, value) => merge(all, value), null);
    const literal = keyed ? literals(call.args.slice(0, -1)) : null;
    this.store(scope, name, keyed ? literal : null, stored, line);
    return { value: null };
  }

  /* A body that need not run -- a loop's, a catch's: walked as an arm and joined with what was there before. */
  arm(start: number, stop: number, scope: Scope, roles: Roles | null, declared: readonly string[] | null): number {
    const arm = new Scope(scope, true);
    for (const name of declared ?? []) arm.declare(name, null);
    this.walk(start, stop, arm, roles);
    scope.join([arm], false);
    return stop;
  }

  /* An if's arms, the else's included: covered when there is an else. */
  ifArms(start: number, end: number, scope: Scope, roles: Roles | null): number {
    const tokens = this.tokens;
    const then = new Scope(scope, true);
    const thenEnd = statementEnd(tokens, start, end);
    this.walk(start, thenEnd, then, roles);
    if (!isWord(tokens[thenEnd], 'else')) { scope.join([then], false); return thenEnd; }
    const other = new Scope(scope, true);
    const elseEnd = statementEnd(tokens, thenEnd + 1, end);
    this.walk(thenEnd + 1, elseEnd, other, roles);
    scope.join([then, other], true);
    return elseEnd;
  }

  /* A switch's cases, each an arm; covered when there is a default. A case that falls through is read as its own arm. */
  caseArms(open: number, scope: Scope, roles: Roles | null): number {
    const tokens = this.tokens;
    const close = matching(tokens, open);
    const labels: number[] = [];
    let depth = 0;
    for (let index = open + 1; index < close; index += 1) {
      const token = at(tokens, index);
      if (token.t === 'punc' && '([{'.includes(token.v)) depth += 1;
      else if (token.t === 'punc' && ')]}'.includes(token.v)) depth -= 1;
      else if (depth === 0 && (isWord(token, 'case') || isWord(token, 'default'))) labels.push(index);
    }
    const arms: Scope[] = [];
    labels.forEach((label, position) => {
      const next = labels[position + 1] ?? close;
      let colon = label + 1;
      for (let pending = 0; colon < next; colon += 1) {
        if (isPunc(tokens[colon], '?')) pending += 1;
        else if (isPunc(tokens[colon], ':') && pending-- === 0) break;
      }
      const arm = new Scope(scope, true);
      this.walk(colon + 1, next, arm, roles);
      arms.push(arm);
    });
    scope.join(arms, labels.some(label => isWord(tokens[label], 'default')));
    return close + 1;
  }

  declaration(start: number, end: number, scope: Scope, roles: Roles | null): number {
    const tokens = this.tokens;
    let index = start;
    while (index < end) {
      const patternStart = index;
      let patternEnd = index;
      if (isPunc(tokens[index], '{') || isPunc(tokens[index], '[')) patternEnd = matching(tokens, index);
      let cursor = patternEnd + 1;
      if (isPunc(tokens[cursor], '!')) cursor += 1;
      if (isPunc(tokens[cursor], ':')) {
        /* A type annotation between the name and the '=': skip it. */
        let depth = 0;
        cursor += 1;
        while (cursor < end) {
          const t = at(tokens, cursor);
          if (t.t === 'punc' && '(<[{'.includes(t.v)) depth += 1;
          if (t.t === 'punc' && ')>]}'.includes(t.v)) depth -= 1;
          if (depth <= 0 && (isPunc(t, '=') || isPunc(t, ';') || isPunc(t, ','))) break;
          if (depth === 0 && t.line > at(tokens, patternEnd).line && !isPunc(t, '|') && !isPunc(t, '&')) break;
          cursor += 1;
        }
      }
      const names = bindingNames(tokens.slice(patternStart, patternEnd + 1));
      if (!isPunc(tokens[cursor], '=')) {
        for (const binding of names) scope.declare(binding.name, null);
        if (isPunc(tokens[cursor], ',')) { index = cursor + 1; continue; }
        return cursor;
      }
      const valueStart = cursor + 1;
      const fn = functionAt(tokens, valueStart, end);
      const only = names.length === 1 ? names[0] : undefined;
      if (fn && only) {
        scope.declare(only.name, null, tokens[patternStart]);
        this.enterFunction(fn, scope, roles, only.name);
        const stop = expressionEnd(tokens, valueStart, end, true);
        if (stop > fn.next) this.expression(fn.next, stop, scope, roles);
        if (!isPunc(tokens[stop], ',')) return afterSemicolon(tokens, stop);
        index = stop + 1;
        continue;
      }
      const stop = expressionEnd(tokens, valueStart, end, true);
      const value = this.expression(valueStart, stop, scope, roles);
      const destructured = isPunc(tokens[patternStart], '{') || isPunc(tokens[patternStart], '[');
      for (const binding of names) {
        let bound = value;
        if (bound && destructured && !binding.rest) bound = { ...bound, whole: false, object: false, wholeInside: null };
        scope.declare(binding.name, bound && extend(bound, this.ctx.path, at(tokens, patternStart).line, bound.built ? 'built into a string' : destructured ? 'taken out of an object' : 'assigned to a variable'), tokens[patternStart]);
      }
      if (only && !destructured) this.literalFields(only.name, valueStart, stop, scope, roles, false);
      if (!isPunc(tokens[stop], ',')) return afterSemicolon(tokens, stop);
      index = stop + 1;
    }
    return index;
  }

  statement(start: number, stop: number, scope: Scope, roles: Roles | null): void {
    const tokens = this.tokens;
    let depth = 0;
    for (let index = start; index < stop; index += 1) {
      const token = at(tokens, index);
      if (token.t === 'punc' && '([{'.includes(token.v)) depth += 1;
      if (token.t === 'punc' && ')]}'.includes(token.v)) depth -= 1;
      if (depth !== 0 || token.t !== 'punc') continue;
      if (token.v === '=>') break;
      if (['=', '+=', '||=', '??=', '&&='].includes(token.v)) {
        const value = this.expression(index + 1, stop, scope, roles);
        this.assignTarget(start, index, value, scope, roles, token);
        if (index === start + 1 && at(tokens, start).t === 'id' && token.v === '=') this.literalFields(at(tokens, start).v, index + 1, stop, scope, roles, false);
        return;
      }
    }
    this.expression(start, stop, scope, roles);
  }

  assignTarget(start: number, eq: number, value: Value, scope: Scope, roles: Roles | null, operator: Token): void {
    const tokens = this.tokens;
    const target = tokens.slice(start, eq);
    const head = target[0];
    if (!head) return;
    const line = at(tokens, start).line;
    const last = target[target.length - 1];
    /* element.innerHTML = x, element.outerHTML += x: the DOM. */
    if (last && (last.v === 'innerHTML' || last.v === 'outerHTML') && (isPunc(target[target.length - 2], '.') || isPunc(target[target.length - 2], '?.'))) {
      if (value) this.sink('dom', value, line);
      return;
    }
    /* window.location = x / location.href = x: a redirect in the browser. */
    const targetText = target.map(t => t.v).join('');
    if (/^(window\.|document\.)?location(\.href)?$/.test(targetText) && value && !value.weak) {
      this.sink('redirect', value, line);
      return;
    }
    /* obj[a][b] = v with a key the caller chose: prototype pollution. */
    if (target.filter(t => isPunc(t, '[')).length >= 2) {
      const chain = readChain(tokens, start, eq);
      if (chain) {
        const keyTaint = chain.calls.filter(call => call.computed).map(call => this.expression(call.open + 1, call.close, scope, roles)).find(Boolean);
        if (keyTaint && keyTaint.param === null) this.sink('merge', keyTaint, line);
        else if (keyTaint && keyTaint.param !== null) this.sink('merge', keyTaint, line);
      }
    }
    if (target.length === 1 && head.t === 'id') {
      const previous = scope.lookup(head.v);
      let next = value && extend(value, this.ctx.path, line, value.built ? 'built into a string' : 'assigned to a variable');
      if (operator.v !== '=') next = merge(previous || null, next);
      scope.assign(head.v, next);
      return;
    }
    if (head.t === 'id' && (isPunc(target[1], '.') || isPunc(target[1], '['))) {
      this.store(scope, head.v, keyOf(target), operator.v === '=' ? value : merge(this.held(scope, [head.v, keyOf(target) ?? '[]']), value), line);
      return;
    }
    if (isPunc(head, '{') || isPunc(head, '[') || (isPunc(head, '(') && isPunc(target[1], '{'))) {
      for (const binding of bindingNames(isPunc(head, '(') ? target.slice(1) : target)) {
        scope.assign(binding.name, value && extend({ ...value, whole: false }, this.ctx.path, line, 'taken out of an object'));
      }
    }
  }

  /* Whether what each test of a list proves is written into this file's text already. */
  get isDecided(): boolean { return this.program.files.get(this.ctx.path)?.isDecided === true; }
  /* What stands in parentheses. `(name as ours$)` holds nothing of a caller's, and `(to as site$)` is no choice of where to go. */
  enclosed(open: number, close: number, scope: Scope, roles: Roles | null): Value {
    const claim = this.isDecided ? this.tokens[close - 1] : undefined;
    if (isWord(claim, OURS)) return null;
    const value = this.expression(open + 1, close, scope, roles);
    return value && isWord(claim, SITE) ? { ...value, cleared: new Set<FlowSinkKind>([...value.cleared ?? [], 'ssrf', 'redirect']) } : value;
  }
  /* Whether a condition finds a value in a list of what is allowed, as far as its words tell: not in one that a caller sends, or puts something into. */
  allows(condition: string, scope: Scope): boolean {
    const said = this.isDecided ? null : ALLOW_LIST.exec(condition);
    const name = said?.[1] ?? said?.[4];
    if (name === undefined) return false;
    return !SENDS.test(name) && !scope.lookup(name) && !grownIn(this.ctx).has(name);
  }

  /* if (cond): a value tested before use is still followed, marked as checked. `arm`: what is done where a list has it and nothing goes on after that, as with a list of what is refused: only there is it one of the list. */
  guard(start: number, stop: number, scope: Scope, arm: Arm | null = null): void {
    const tokens = this.tokens;
    const text = tokens.slice(start, stop).map(t => t.v).join(' ');
    if (!CHECK_TEXT.test(text)) return;
    /* An allow-list lookup or a check of the value's whole shape settles it; any other test leaves it to be confirmed. */
    const isListed = this.allows(text, scope);
    const allowList = STRONG_CHECK.test(text) || isListed;
    /* Where it holds, up to which line. */
    const [within, to] = arm && isListed ? [arm.scope, arm.end] : [scope, this.bodyEndLine || Infinity];
    for (let index = start; index < stop; index += 1) {
      const token = at(tokens, index);
      if (token.t !== 'id' || isPunc(tokens[index - 1], '.') || isPunc(tokens[index - 1], '?.')) continue;
      /* settled: a line that splices only settled names is not a lead either, whatever the name held */
      if (allowList && this.mode === 'flow' && Array.isArray(this.ctx.settled)) this.ctx.settled.push({ name: token.v, from: token.line, to });
      const value = scope.lookup(token.v);
      if (!value) continue;
      if (allowList) within.assign(token.v, null);
      if ((!allowList || within !== scope) && !value.guarded) scope.assign(token.v, { ...value, guarded: { path: this.ctx.path, line: token.line } });
    }
  }

  enterFunction(fn: FnInfo, scope: Scope, roles: Roles | null, name: string | null): void {
    const child = new Scope(scope);
    const hint = this.sub ? null : this.hintFor(fn, name);
    const inner = handlerRoles(fn, hint);
    const handed = this.handed && this.handed.at === fn.start ? this.handed.value : null;
    this.handed = null;
    fn.params.forEach((param, position) => {
      for (const binding of param) {
        let value: Value = null;
        const nest = binding.decorator === undefined ? undefined : entryOf(NEST_SOURCES, binding.decorator);
        if (this.mode === 'summary' && this.summaryOf && this.summaryOf.fn === fn) {
          value = taint('parameter', this.ctx.path, fn.line, { param: position, note: 'a parameter' });
          /* A response handed to a helper is still the response. */
          if (/^(res|response|reply)$/.test(binding.name)) inner.response.add(binding.name);
        } else if (inner.actionArgs) {
          value = taint('action argument', this.ctx.path, fn.line, { note: 'a server action’s argument, sent by the browser' });
        } else if (binding.decorator && nest) {
          value = taint(nest, this.ctx.path, fn.line, { whole: binding.decorator === 'Body' && param.length === 1, note: `${nest} enters here` });
        } else if (inner.params.has(binding.name)) {
          value = taint('route parameter', this.ctx.path, fn.line, { note: 'a route parameter enters here' });
        } else if (handed && position === 0) {
          value = { ...extend(handed, this.ctx.path, fn.line, 'handed to a callback'), whole: false, wholeInside: null };
        }
        child.declare(binding.name, value);
        if (binding.decorator === 'Req' || binding.decorator === 'Request') inner.request.add(binding.name);
        if (binding.decorator === 'Res' || binding.decorator === 'Response') inner.response.add(binding.name);
      }
    });
    const parentRoles = roles || EMPTY_ROLES;
    const merged: Roles = {
      request: new Set([...parentRoles.request, ...inner.request]),
      response: new Set([...parentRoles.response, ...inner.response]),
      honoCtx: new Set([...parentRoles.honoCtx, ...inner.honoCtx]),
      params: new Set([...parentRoles.params, ...inner.params]),
      context: new Set([...parentRoles.context, ...inner.context]),
      urlNames: new Set([...parentRoles.urlNames, ...inner.urlNames]),
      message: inner.message || parentRoles.message,
      lambda: inner.lambda || parentRoles.lambda
    };
    /* A parameter that reuses the parent's request name is not the request here. */
    for (const param of fn.params) for (const binding of param) {
      if (!inner.request.has(binding.name)) { merged.request.delete(binding.name); merged.honoCtx.delete(binding.name); }
      if (!inner.response.has(binding.name)) merged.response.delete(binding.name);
    }
    /* how far a check made in this function holds: to its last line */
    const outerEnd = this.bodyEndLine;
    this.bodyEndLine = this.tokens[fn.bodyEnd]?.line ?? outerEnd;
    if (fn.block) this.walk(fn.bodyStart, fn.bodyEnd, child, merged);
    else {
      const value = this.expression(fn.bodyStart, fn.bodyEnd, child, merged);
      if (this.summaryOf && this.summaryOf.fn === fn) noteReturn(this.summaryOf, value);
    }
    this.bodyEndLine = outerEnd;
    if (hint && hint.route && this.mode === 'flow') {
      hint.route.bodyStart = fn.bodyStart;
      hint.route.bodyEnd = fn.bodyEnd;
      hint.route.handlerLine = fn.line;
      const body = this.tokens.slice(fn.bodyStart, fn.bodyEnd);
      hint.route.bodyText = body.map(t => t.t === 'tpl' ? t.parts.join(' ') : t.v).join(' ');
      if (hint.route.framework === 'express') {
        const tie = expressPolicyTie(body, hint.route.bodyText, fn.params[0]?.[0]?.name, fn.params[1]?.[0]?.name);
        if (tie !== undefined) hint.route.policyTied = tie;
      }
    }
  }

  hintFor(fn: FnInfo, name: string | null): Hint | null {
    const hint = this.ctx.handlerHints.get(fn.start);
    if (hint) return hint;
    const named = name ? this.ctx.namedHandlers.get(name) : undefined;
    if (named) return named;
    return null;
  }

  /* ---- expressions ---- */
  /* Every walker evaluates through here, so nesting is counted once for the file, whichever walker recurses. */
  expression(start: number, stop: number, scope: Scope, roles: Roles | null): Value {
    const ctx = this.ctx;
    const depth = ctx.nesting || 0;
    if (depth >= MAX_NESTING) { ctx.tooDeep = true; return null; }
    ctx.nesting = depth + 1;
    try { return this.evaluate(start, stop, scope, roles); } finally { ctx.nesting = depth; }
  }

  evaluate(start: number, stop: number, scope: Scope, roles: Roles | null): Value {
    const ternary = this.ternary(start, stop, scope, roles);
    if (ternary !== undefined) return ternary;
    const tokens = this.tokens;
    let result: Value = null;
    let index = start;
    let concat = false;
    let sawString = false;
    let sawTemplate = false;
    let operands = 0;
    const htmlParts: string[] = [];
    while (index < stop) {
      const token = tokens[index];
      if (!token) break;
      const fn = functionAt(tokens, index, stop);
      if (fn) {
        this.enterFunction(fn, scope, roles, null);
        index = Math.max(fn.next, index + 1);
        continue;
      }
      if (token.t === 'tpl') {
        operands += 1;
        const read = this.onwards(this.template(token, scope, roles), index, stop, scope, roles);
        result = merge(result, read.value);
        sawString = true;
        sawTemplate = true;
        index = read.next;
        continue;
      }
      if (token.t === 'str') { sawString = true; htmlParts.push(token.v); index += 1; continue; }
      if (isPunc(token, '+')) { concat = true; index += 1; continue; }
      if (isWord(token, 'new')) {
        operands += 1;
        const chain = readChain(tokens, index + 1, stop);
        if (chain) {
          result = merge(result, this.newExpression(chain, scope, roles));
          index = Math.max(chain.end, index + 2);
          continue;
        }
        index += 1;
        continue;
      }
      if (token.t === 'id' || (token.t === 'kw' && ['this', 'super'].includes(token.v))) {
        const chain = readChain(tokens, index, stop);
        if (chain) {
          operands += 1;
          result = merge(result, this.chain(chain, scope, roles, undefined));
          index = Math.max(chain.end, index + 1);
          continue;
        }
      }
      if (isPunc(token, '(') || isPunc(token, '[') || isPunc(token, '{')) {
        operands += 1;
        const close = matching(tokens, index);
        let value: Value;
        if (isPunc(token, '{')) value = this.objectLiteral(index, close, scope, roles);
        else if (isPunc(token, '[')) value = this.arrayLiteral(index, close, scope, roles);
        else value = this.enclosed(index, close, scope, roles);
        const read = isPunc(token, '(') ? this.onwards(value, close, stop, scope, roles) : { value, next: close + 1 };
        result = merge(result, read.value);
        index = read.next;
        continue;
      }
      index += 1;
    }
    if (result && sawString && (concat || sawTemplate)) {
      const text = literalText(tokens.slice(start, stop));
      result = { ...result, built: true, sql: result.sql || SQL_WORDS.test(text), html: result.html || HTML_TEXT.test(text), whole: false, wholeInside: null };
    }
    if (result && concat && (result.param !== null || result.cleared?.has('html')) && (operands !== 1 || !htmlTextPieces(htmlParts))) {
      return this.htmlContext(result, at(tokens, start).line);
    }
    return result;
  }

  /* Where the chain ends that goes on at `from`: `.field(…)[…]`. */
  chainEnd(from: number, stop: number): number {
    const tokens = this.tokens;
    let cursor = from;
    while (cursor < stop) {
      const token = at(tokens, cursor);
      const isNamed = isPunc(tokens[cursor - 1], '.') || isPunc(tokens[cursor - 1], '?.');
      if (isPunc(token, '(') || isPunc(token, '[')) cursor = matching(tokens, cursor) + 1;
      else if (isPunc(token, '.') || isPunc(token, '?.') || isPunc(token, '!') || token.t === 'tpl' || ((token.t === 'id' || token.t === 'kw') && isNamed)) cursor += 1;
      else break;
    }
    return Math.min(cursor, stop);
  }
  /* `(await x.json()).field`, `(a || b).trim()`, `` `<p>${a}</p>`.replace(…) ``: the chain that goes on at the token after `last` is read on that value. */
  onwards(value: Value, last: number, stop: number, scope: Scope, roles: Roles | null): { readonly value: Value; readonly next: number } {
    const tokens = this.tokens;
    if (isPunc(tokens[last + 1], '.') || isPunc(tokens[last + 1], '?.')) {
      /* No more of a line is looked at than the chain: one of a hundred thousand such would be gone through as often. */
      const virtual: Token[] = [{ t: 'id', v: '#value', line: at(tokens, last).line, i: last }, ...tokens.slice(last + 1, this.chainEnd(last + 1, stop))];
      const chain = readChain(virtual, 0, virtual.length);
      if (chain) {
        const inner = new Scope(scope);
        inner.declare('#value', value);
        return { value: this.child(virtual).chain(chain, inner, roles, undefined), next: last + chain.end };
      }
    }
    return { value, next: last + 1 };
  }

  /*
   * cond ? a : b. A condition that checks the value against an allow-list or
   * compares it (`ALLOWED.includes(x) ? x : 'name'`) makes the result one of
   * a known set: nothing to follow. Otherwise the result is either branch.
   */
  ternary(start: number, stop: number, scope: Scope, roles: Roles | null): Value | undefined {
    const tokens = this.tokens;
    let depth = 0;
    let question = -1;
    let colon = -1;
    let nested = 0;
    for (let index = start; index < stop; index += 1) {
      const token = at(tokens, index);
      if (token.t === 'punc' && '([{'.includes(token.v)) depth += 1;
      if (token.t === 'punc' && ')]}'.includes(token.v)) depth -= 1;
      if (depth !== 0 || token.t !== 'punc') continue;
      if (token.v === '=>') return undefined;
      if (token.v === '?') { if (question < 0) question = index; else nested += 1; }
      else if (token.v === ':' && question >= 0) { if (nested) nested -= 1; else { colon = index; break; } }
    }
    if (question <= start || colon < 0) return undefined;
    this.expression(start, question, scope, roles);
    const condition = tokens.slice(start, question).map(t => t.v).join(' ');
    const yes = this.expression(question + 1, colon, scope, roles);
    const no = this.expression(colon + 1, stop, scope, roles);
    if (this.allows(condition, scope)) return null;
    return merge(yes, no);
  }

  template(token: TemplateToken, scope: Scope, roles: Roles | null): Value {
    let value: Value = null;
    for (const expr of token.exprs) value = merge(value, this.child(expr).expression(0, expr.length, scope, roles));
    if (!value) return null;
    if ((value.param !== null || value.cleared?.has('html')) && (token.exprs.length !== 1 || !htmlTextPieces(token.parts))) value = this.htmlContext(value, token.line);
    const text = token.parts.join(' ');
    return { ...value, built: true, sql: value.sql || SQL_WORDS.test(text), html: value.html || HTML_TEXT.test(text), whole: false, wholeInside: null };
  }

  arrayLiteral(open: number, close: number, scope: Scope, roles: Roles | null): Value {
    const value = this.expression(open + 1, close, scope, roles);
    return value ? { ...value, whole: false, wholeInside: null } : null;
  }

  objectLiteral(open: number, close: number, scope: Scope, roles: Roles | null): Value {
    const tokens = this.tokens;
    let result: Value = null;
    let wholeInside: Value = null;
    let index = open + 1;
    while (index < close) {
      const token = tokens[index];
      if (!token) break;
      /* dangerouslySetInnerHTML={{ __html: value }} */
      if (token.t === 'id' && token.v === '__html' && isPunc(tokens[index + 1], ':')) {
        const stop = expressionEnd(tokens, index + 2, close, true);
        const value = this.expression(index + 2, stop, scope, roles);
        if (value) this.sink('dom', value, token.line);
        index = stop + 1;
        continue;
      }
      const fn = functionAt(tokens, index, close);
      if (fn) { this.enterFunction(fn, scope, roles, fn.name); index = Math.max(fn.next, index + 1); continue; }
      if ((token.t === 'id' || token.t === 'str' || token.t === 'kw') && isPunc(tokens[index + 1], ':')) {
        const stop = expressionEnd(tokens, index + 2, close, true);
        const value = this.expression(index + 2, stop, scope, roles);
        if (value && (value.whole || value.wholeInside) && WRITE_KEYS.test(token.v)) wholeInside = value.whole ? value : value.wholeInside ?? null;
        result = merge(result, value);
        index = stop + 1;
        continue;
      }
      if (isPunc(token, '...')) {
        const stop = expressionEnd(tokens, index + 1, close, true);
        const value = this.expression(index + 1, stop, scope, roles);
        if (value && value.whole) wholeInside = value;
        result = merge(result, value);
        index = stop + 1;
        continue;
      }
      if (token.t === 'id' && (isPunc(tokens[index + 1], ',') || index + 1 >= close)) {
        const value = scope.lookup(token.v) || null;
        if (value && value.whole && WRITE_KEYS.test(token.v)) wholeInside = value;
        result = merge(result, value);
        index += 2;
        continue;
      }
      index += 1;
    }
    if (!result) return null;
    return { ...result, whole: false, object: true, wholeInside };
  }

  newExpression(chain: Chain, scope: Scope, roles: Roles | null): Value {
    const call = chain.calls[0];
    if (!call || !call.args) return null;
    /* The constructor is the chain up to its own call: new a.B(x).c() constructs a.B. */
    const name = chain.segments[call.index] ?? '';
    const args = call.args.map(arg => this.argValue(arg, scope, roles));
    const line = call.line;
    const any = args.find(Boolean);
    if (name === 'Function' && any) { this.sink('code', any, line); return null; }
    if (name === 'RegExp' && args[0]) { this.sink('regex', args[0], line); return null; }
    if (name === 'Response' && args[0]?.html) { this.sink('html', args[0], line); return null; }
    const first = args[0];
    if (/^(Worker|Script)$/.test(name) && first && (chain.segments[0] === 'vm' || name === 'Worker')) { this.sink('code', first, line); return null; }
    let value: Value = null;
    if ((name === 'URL' || name === 'URLSearchParams' || name === 'Request' || name === 'Headers') && first) value = extend(first, this.ctx.path, line, 'parsed as a URL');
    else if (MASS_CONSTRUCT.test(name) && first && (first.whole || first.wholeInside) && !/^(URL|Map|Set|Error|Date|Promise|Response|Request|Headers|FormData|Blob|Buffer|Array|Object|String|Number|RegExp|WeakMap|NextResponse)$/.test(name)) {
      this.sink('mass', first.whole ? first : first.wholeInside, line);
      return null;
    }
    /* new URLSearchParams(location.search).get('q'): the chain goes on from the new object. */
    for (const next of chain.calls.slice(1)) {
      if (next.computed) continue;
      const result = this.call(chain.segments.slice(0, next.index + 1), next, value, scope, roles);
      value = result ? result.value : null;
    }
    return value;
  }

  /* An argument's value: its tokens evaluated where they sit. */
  argValue(arg: Tokens | undefined, scope: Scope, roles: Roles | null): Value {
    const head = arg?.[0];
    const tail = arg?.[arg.length - 1];
    if (!arg || !head || !tail) return null;
    const first = head.i;
    const last = tail.i;
    if (Number.isInteger(first) && Number.isInteger(last) && this.tokens[first] === head && this.tokens[last] === tail) {
      return this.expression(first, last + 1, scope, roles);
    }
    return this.child(arg).expression(0, arg.length, scope, roles);
  }

  /*
   * The value that leads an argument: the first operand before any `+`, or
   * a template's first piece. `fetch(BASE + id)` is led by a constant, and
   * `res.redirect('/x/' + id)` by a local path; only a value the caller
   * controls at the front can choose where a request or a redirect goes.
   */
  lead(arg: Tokens | undefined, scope: Scope, roles: Roles | null): Lead {
    const first = arg?.[0];
    if (!arg || !first) return { literal: null, value: null };
    if (first.t === 'str') return { literal: first.v, value: null };
    if (first.t === 'tpl') {
      const opening = first.parts[0];
      if (opening) return { literal: opening, value: null };
      const expr = first.exprs[0];
      return { literal: null, value: expr ? this.child(expr).expression(0, expr.length, scope, roles) : null };
    }
    let depth = 0;
    let cut = arg.length;
    for (let index = 0; index < arg.length; index += 1) {
      const token = at(arg, index);
      if (token.t === 'punc' && '([{'.includes(token.v)) depth += 1;
      if (token.t === 'punc' && ')]}'.includes(token.v)) depth -= 1;
      if (depth === 0 && isPunc(token, '+')) { cut = index; break; }
    }
    return { literal: null, value: this.argValue(arg.slice(0, cut), scope, roles) };
  }

  /* Is this chain something a caller sends? */
  source(segments: readonly string[], chain: Chain, roles: Roles | null): Found | null {
    const root = segments[0] ?? '';
    if (roles && roles.request.has(root)) {
      const field = segments[1];
      const nested = entryOf(REQUEST_FIELDS, segments[2]);
      if (roles.honoCtx.has(root) && field === 'req') {
        if (nested) return { kind: nested };
        return null;
      }
      if (root === 'ctx' && field === 'request' && nested) return { kind: nested, whole: segments.length === 3 && segments[2] === 'body' };
      const kind = entryOf(REQUEST_FIELDS, field);
      if (root === 'ctx' && (field === 'query' || field === 'params') && kind) return { kind };
      if (field && kind) {
        if (roles.lambda && !['body', 'queryStringParameters', 'pathParameters', 'headers', 'multiValueQueryStringParameters'].includes(field)) return null;
        if (field === 'url' && chain.calls.length) return { kind };
        /* the whole body, or the whole parsed query string (qs turns ?a[$ne]=1 into an object) */
        return { kind, whole: segments.length === 2 && (field === 'body' || field === 'query') && !chain.calls.length };
      }
      if (field === 'nextUrl' && segments.includes('searchParams')) return { kind: 'query string' };
    }
    if (roles && roles.context.has(root) && segments[1] === 'params') return { kind: 'route parameter' };
    if (roles && roles.urlNames && roles.urlNames.has(root) && segments[1] === 'searchParams') return { kind: 'query string' };
    if (roles && roles.message && roles.message === root && segments[1] === 'data') return { kind: 'message from another window' };
    const joined = segments.join('.');
    /* location.hash.slice(1): the URL is what the first call is made on */
    const opening = chain.calls[0];
    const head = opening ? segments.slice(0, opening.index).join('.') : joined;
    if (BROWSER_LOCATION.test(joined) || BROWSER_LOCATION.test(head)) return { kind: 'the page’s URL' };
    if (/^(router)\.query$/.test(joined) || /^(this\.)?\$route\.(query|params)$/.test(joined) || /^route\.(query|params)$/.test(joined)) return { kind: 'the page’s URL' };
    return null;
  }

  /* How many calls there may be in a row, `a.b().c()`, before the rest of them is left unknown: each is called on all that comes before it. */
  static readonly MAX_ROW = 500;

  chain(chain: Chain, scope: Scope, roles: Roles | null, receiver?: Value): Value {
    const tokens = this.tokens;
    const segments = chain.segments;
    const line = tokens[chain.start]?.line ?? 0;
    let value = receiver;
    if (value === undefined) {
      const found = this.source(segments, chain, roles);
      if (found) value = taint(found.kind, this.ctx.path, line, { whole: found.whole, weak: found.weak });
      else value = this.held(scope, segments);
      if (!value && segments[0] === 'useSearchParams') value = taint('the page’s URL', this.ctx.path, line);
      /* A count is not content: x.length, x.size, x.byteLength carry nothing the caller wrote. */
      if (value && segments.slice(1).some(segment => /^(length|size|byteLength|count|isArray)$/.test(segment))) value = null;
      /* A field read off the whole body is no longer the whole body. */
      if (value && segments.length > 1 && value.whole && !found) value = { ...value, whole: false, wholeInside: null };
    }
    for (const [place, call] of chain.calls.entries()) {
      if (place >= JsWalker.MAX_ROW) { this.ctx.tooDeep = true; break; }
      if (call.computed) {
        this.expression(call.open + 1, call.close, scope, roles);
        if (value && value.whole) value = { ...value, whole: false };
        continue;
      }
      const calleeSegments = segments.slice(0, call.index + 1);
      const result = this.call(calleeSegments, call, value, scope, roles);
      value = result ? result.value : null;
      if (result && result.stop) break;
    }
    return value;
  }

  /*
   * One call: report a sink if a caller's value reaches one, and say what the
   * call returns -- nothing for a sanitiser, the model's reply for a model,
   * the argument for a helper that returns it, the receiver for a method.
   */
  call(segments: readonly string[], call: CallStep | TaggedStep, receiver: Value, scope: Scope, roles: Roles | null): CallResult {
    const name = lastOf(segments);
    const line = call.line || 0;
    if (call.tagged) {
      const value = this.template(call.tagged, scope, roles);
      /* sql`...` from a tagged-template library is parameterised; zx's $`...` runs a shell. */
      if (value && segments.length === 1 && segments[0] === '$') this.sink('command', value, line);
      return { value: null, stop: true };
    }
    if (receiver && HANDS_ON.test(name)) this.handed = { at: call.args[0]?.[0]?.i ?? -1, value: receiver };
    const args = call.args.map(arg => this.argValue(arg, scope, roles));
    this.handed = null;
    const kept = this.container(segments, call, args, scope, roles, line);
    if (kept) return kept;
    const resolved = resolveCallee(segments, this.ctx);
    const module = resolved.module || '';
    const root = segments[0] ?? '';
    const objectName = segments.length > 1 ? segments[segments.length - 2] ?? '' : '';
    const r = roles || EMPTY_ROLES;

    /* A request's body, read by a call: await request.json(), c.req.query('q'). */
    if (r.request.has(root) && segments.length === 2 && REQUEST_BODY_CALLS.has(name)) {
      return { value: taint('request body', this.ctx.path, line, { whole: name === 'json' || name === 'formData' }) };
    }
    const hono = entryOf(HONO_CALLS, name);
    if (r.honoCtx.has(root) && segments[1] === 'req' && hono) {
      return { value: taint(hono, this.ctx.path, line, { whole: name === 'json' || name === 'parseBody' }) };
    }
    if (receiver && ['get', 'getAll'].includes(name) && (segments.includes('searchParams') || segments.includes('query') || receiver.kind === 'query string' || receiver.kind === 'the page’s URL' || receiver.kind === 'request body')) {
      /* What stands in an address is decoded: it is not that address, and no text that was escaped for a page. */
      return { value: extend({ ...receiver, whole: false, cleared: receiver.cleared?.has('nosql') ? A_TEXT : null }, this.ctx.path, line, 'read from the request') };
    }

    /* A model's reply is data somebody else's prompt shaped. */
    const chainText = segments.join('.');
    const modelCall = (MODEL_CHAINS.test(chainText) && (MODEL_ROOTS.test(root) || /openai|anthropic|groq|mistral|cohere|google|genai|@ai-sdk/i.test(module)) &&
      call.args.some(arg => arg.some(t => t.t === 'id' && ['model', 'messages', 'contents', 'input', 'prompt'].includes(t.v)))) || (VERCEL_AI.has(name) && segments.length === 1);
    if (modelCall) {
      this.promptSink(call, scope, roles);
      return { value: taint('model reply', this.ctx.path, line, { note: 'a language model’s reply enters here' }) };
    }

    /* Sanitisers (uranus-sanitise.ts), and a replace that keeps only letters, digits, underscore and hyphen. */
    const transform = this.jsTransform(segments, chainText, args, call, receiver, scope, roles);
    if (transform) return transform;
    if (receiver && isAllowListReplace(name, call.args)) return { value: null };

    if (this.sinkForCall(segments, module, name, objectName, args, call, receiver, r, line, scope, roles)) return { value: null };

    /* A helper this file or an imported file defines. */
    const summary = this.summaryFor(segments);
    if (summary) return { value: this.throughSummary(summary, args, call.args, line, scope, roles, false) };

    const any = args.find(Boolean);
    const undoing = any && !receiver ? this.undoes(segments, chainText, call) : null;
    if (any && undoing !== null) return { value: this.undone(undoing ? any : this.unverified(any, line, 'method return could not be verified'), line) };
    /* Methods on a tainted value carry it: .trim(), .toString(), .then(...). */
    if (receiver) {
      if (/^(then|catch|finally)$/.test(name)) return { value: receiver };
      if (/^(json|text|formData)$/.test(name) && receiver.kind === 'request body') return { value: receiver };
      if (isPutBack(name, call.args)) return { value: this.undone(receiver, line) };
      return { value: extend({ ...asText(receiver), whole: false, wholeInside: null }, this.ctx.path, line, 'transformed') };
    }
    if (any && segments.length === 1 && !NON_CARRYING.test(name)) return { value: extend({ ...asText(any), whole: false }, this.ctx.path, line, 'passed through a function') };
    if (any && segments.length > 1 && CARRYING_METHOD.test(name)) {
      if (name === 'stringify' || name === 'parse') return { value: { ...(chainText === 'JSON.parse' ? any : asText(any)), whole: false, wholeInside: null } };
      return { value: extend({ ...asText(any), whole: false, wholeInside: null }, this.ctx.path, line, name === 'join' || name === 'resolve' ? 'joined into a path' : 'transformed') };
    }
    if (any && this.summaryOf && segments.length > 1) return { value: this.unverified(any, line, 'method return could not be verified') };
    return { value: null };
  }

  /* A contract belongs to a particular callee. The scope carries each current
   * binding's declaration. The module index supplies outer bindings even when
   * a function is summarised before its caller is walked. */
  jsTransform(segments: readonly string[], joined: string, args: readonly Value[], call: CallStep, receiver: Value, scope: Scope, roles: Roles | null): CallResult | null {
    const root = segments[0];
    const bindings = this.ctx.bindings;
    if (!root || !bindings) return null;
    const imported = this.ctx.imports.get(root);
    const name = lastOf(segments);
    const member = imported && (imported.name === '*' || imported.name === 'default')
      ? segments.slice(1).join('.') : [imported?.name, ...segments.slice(1)].join('.');
    const exported = imported && jsExportTransform(imported.module, member);
    const intrinsic = jsIntrinsic(joined);
    if (!exported && !intrinsic && !jsTransformName(name) && !(imported && jsTransformName(member))) return null;

    const local = scope.declaration(root);
    const declaration = local === undefined ? bindings.moduleScope.get(root) : local;
    const property = segments.length > 1 ? name : imported?.name;
    const changedMember = property && (bindings.writtenMembers.has(property) || bindings.writtenMembers.has('[]'));
    const stable = !bindings.written.has(root) && !changedMember;
    const site = imported?.declaration;
    const sameImport = site && declaration === site && stable
      && (isWord(site, 'import') || (!bindings.moduleScope.has('require') && !bindings.written.has('require') && scope.declaration('require') === undefined));
    let known: Sanitising | null = null;
    if (exported && 'contract' in exported && sameImport && args.length === 1) known = exported;
    if (intrinsic && declaration === undefined && !imported && stable && !this.ctx.functions.has(root)) known = intrinsic;
    if (known) {
      if ('safe' in known) return { value: null };
      const value = args[0];
      if ('contract' in known && value) return { value: { ...sanitised(value, known.contract, this.ctx.path, call.line, 'sanitised for one context', MAX_STEPS), uncertainHtml: false, wholeInside: null } };
      return { value: null };
    }

    const own = this.ctx.functions.get(joined);
    const identified = stable && own && 'declaration' in own && own.declaration && own.declaration === declaration;
    const body = identified || (sameImport && imported?.module.startsWith('.')) ? this.summaryFor(segments) : null;
    if (body) return { value: this.throughSummary(body, args, call.args, call.line, scope, roles, true) };

    /* The unresolved result can carry any argument. A name or policy option
     * supplies neither proof of safety nor proof that the sink is unsafe. */
    const input = args.reduce(merge, receiver);
    const affected = sameImport && exported && 'conditional' in exported ? exported.conditional : undefined;
    return { value: input && this.unverified(input, call.line, 'transform contract could not be verified', affected) };
  }

  htmlContext(value: FlowValue, line: number): FlowValue {
    if (value.cleared?.has('html')) return this.unverified(value, line, 'HTML insertion context could not be verified');
    return { ...value, uncertainHtml: true };
  }

  unverified(value: FlowValue, line: number, note: string, sinks?: ReadonlySet<FlowSinkKind>): FlowValue {
    return { ...extend(value, this.ctx.path, line, note), cleared: null,
      guarded: value.guarded ?? { path: this.ctx.path, line, unverifiedTransform: true, sinks } };
  }

  /* A sanitising call: a safe result ends the value; a claim, or a destination check, that this repository defines is read from its body; a contract clears the value for its own sinks. */
  sanitisedCall(how: Sanitising, defined: () => Summary | null, args: readonly Value[], receiver: Value, argTokens: readonly Tokens[] | null, line: number, scope: Scope, roles: Roles | null): Value {
    if ('safe' in how) return null;
    const body = 'contract' in how && how.contract !== CONTRACTS.url ? null : defined();
    if (body) return this.throughSummary(body, args, argTokens, line, scope, roles, true);
    const input = 'contract' in how ? args.find(Boolean) || receiver : null;
    return input && 'contract' in how ? { ...sanitised(input, how.contract, this.ctx.path, line, 'sanitised for one context', MAX_STEPS), wholeInside: null } : null;
  }

  /* A call to a function this repository defines: its arguments reach its sinks, and what it returns is as safe as its body left it. */
  throughSummary(summary: Summary, args: readonly Value[], argTokens: readonly Tokens[] | null, line: number, scope: Scope, roles: Roles | null, claims: boolean): Value {
    args.forEach((value, position) => {
      if (!value) return;
      for (const sink of summary.sinks.filter(entry => entry.param === position + summary.shift)) this.throughHelper(value, sink, line, argTokens ? argTokens[position] ?? null : null, scope, roles);
    });
    let joined: Value = null;
    for (const position of summary.returns) {
      const argument = args[position - summary.shift];
      if (!argument) continue;
      const returned = summary.returned.get(position);
      const value = returnedThrough(extend(argument, this.ctx.path, line, claims ? 'passed through a function named as a sanitiser' : 'passed through a function'), returned, claims ? { path: this.ctx.path, line } : null);
      joined = merge(joined, returned?.uncertainHtml ? this.htmlContext(value, line) : value);
    }
    return joined;
  }

  /* A system prompt or a system message built from what a caller sent. */
  promptSink(call: CallStep, scope: Scope, roles: Roles | null): void {
    const tokens = this.tokens;
    for (let index = call.open + 1; index < call.close; index += 1) {
      const token = tokens[index];
      if (!token) break;
      if (token.t === 'id' && (token.v === 'system' || token.v === 'instructions') && isPunc(tokens[index + 1], ':')) {
        const stop = expressionEnd(tokens, index + 2, call.close, true);
        const value = this.expression(index + 2, stop, scope, roles);
        if (value && value.kind !== 'model reply') this.sink('prompt', value, token.line);
      }
      if (token.t === 'id' && token.v === 'role' && isPunc(tokens[index + 1], ':') && tokens[index + 2]?.t === 'str' && at(tokens, index + 2).v === 'system') {
        let cursor = index + 3;
        while (cursor < call.close && !(at(tokens, cursor).t === 'id' && at(tokens, cursor).v === 'content' && isPunc(tokens[cursor + 1], ':')) && !isPunc(tokens[cursor], '}')) cursor += 1;
        const content = tokens[cursor];
        if (content && content.v === 'content') {
          const stop = expressionEnd(tokens, cursor + 2, call.close, true);
          const value = this.expression(cursor + 2, stop, scope, roles);
          if (value && value.kind !== 'model reply') this.sink('prompt', value, content.line);
        }
      }
    }
  }

  sinkForCall(segments: readonly string[], module: string, name: string, objectName: string, args: readonly Value[], call: CallStep, receiver: Value, r: Roles, line: number, scope: Scope, roles: Roles | null): boolean {
    const first = args[0];
    const root = segments[0] ?? '';
    const argTokens = (index: number): Tokens => call.args[index] || [];
    /* Code. */
    if ((segments.length === 1 && (name === 'eval' || name === 'Function')) || ((/^(node:)?vm$/.test(module) || root === 'vm') && /^(runIn\w*|compileFunction)$/.test(name))) {
      const value = args.find(Boolean);
      if (value) { this.sink('code', value, line); return true; }
      return false;
    }
    if ((name === 'setTimeout' || name === 'setInterval') && segments.length === 1 && first && first.built) { this.sink('code', first, line); return true; }
    /* Shell. */
    const childProcess = CHILD_PROCESS.test(module) || /^(child_process|cp|childProcess|proc)$/.test(root);
    if ((childProcess || /^(shell|shelljs)$/.test(root)) && /^(exec|execSync)$/.test(name)) {
      if (first) { this.sink('command', first, line); return true; }
      return false;
    }
    if (childProcess && /^(spawn|spawnSync|execFile|execFileSync)$/.test(name)) {
      const shell = call.args.some(arg => arg.some((t, i) => t.v === 'shell' && isPunc(arg[i + 1], ':') && arg[i + 2] !== undefined && at(arg, i + 2).v !== 'false'));
      /* A shell reads the arguments as it reads the command. */
      const [said, open] = [first ?? (args[1]?.object ? null : args[1]), this.tokens[call.open]];
      if (said && shell) this.sink('command', said, line, open?.t === 'punc' ? open.offset : undefined);
      return Boolean(said && shell);
    }
    if ((module === 'execa' || root === 'execa') && /^(command|commandSync|execaCommand|execaCommandSync)$/.test(name) && first) { this.sink('command', first, line); return true; }
    /* SQL. */
    if (/^(\$queryRawUnsafe|\$executeRawUnsafe|unsafe)$/.test(name) && first) { this.sink('sql', first, line); return true; }
    if (name === 'raw' && /^(knex|db|trx|sequelize|sql|Prisma|drizzle|database)$/i.test(objectName) && first) { this.sink('sql', first, line); return true; }
    if (/^(whereRaw|orWhereRaw|havingRaw|orderByRaw|joinRaw|selectRaw|groupByRaw|fromRaw)$/.test(name) && first && first.built) { this.sink('sql', first, line); return true; }
    if (/^(query|execute|exec|all|get|run|prepare|each|many|one|none|any|oneOrNone|manyOrNone|result|sql)$/.test(name) && segments.length > 1 && first) {
      const dbLike = DB_OBJECT.test(objectName) || /(^pg$|mysql|sqlite|postgres|mssql|oracledb|pg-promise|sequelize|knex|@neondatabase|@vercel\/postgres|@planetscale|libsql|drizzle|typeorm|mikro-orm)/.test(module);
      if (first.sql && (dbLike || /^(query|execute)$/.test(name))) { this.sink('sql', first, line); return true; }
      if (dbLike && /^(query|execute|exec|all|run|prepare|many|one|none|any)$/.test(name) && (first.built ? (this.sink('sql', first, line), true) : this.handedStatement(first, line))) return true;
    }
    if (segments.length === 1 && /^(query|execute|sql)$/.test(name) && first && first.sql) { this.sink('sql', first, line); return true; }
    /* Server-side templates. */
    if ((/^(ejs|pug|jade|handlebars|Handlebars|nunjucks|mustache|Mustache|_|lodash|dot|hogan|Eta|eta)$/.test(root) || /^(ejs|pug|handlebars|nunjucks|mustache|lodash|eta)$/.test(module)) && /^(render|compile|template|renderString|compileTemplate)$/.test(name) && first) {
      this.sink('template', first, line); return true;
    }
    /* Outbound requests from the server. */
    const httpCall = (segments.length === 1 && (/^(fetch|got|needle|ky|ofetch|\$fetch|axios|undiciFetch)$/.test(name) || (name === 'request' && /^(request|undici|needle|got)$/.test(module))) && !r.request.has(root) && !this.ctx.functions.has(name)) ||
      (HTTP_CLIENT_ROOTS.test(root) && !r.request.has(root) && /^(get|post|put|patch|delete|head|request|options|stream)$/.test(name) && segments.length === 2) ||
      (/^(axios|got|node-fetch|undici|needle|superagent|ky|ofetch|cross-fetch|isomorphic-fetch|http|https|node:http|node:https)$/.test(module) && (segments.length === 1 || /^(get|post|put|patch|delete|head|request|fetch|stream)$/.test(name)));
    if (httpCall && first && !this.ctx.client) {
      const lead = this.lead(argTokens(0), scope, roles);
      const fixed = lead.literal !== null && (ABSOLUTE_PREFIX.test(lead.literal) || LOCAL_PATH_PREFIX.test(lead.literal));
      if (!fixed && lead.value) { this.sink('ssrf', lead.value, line); return true; }
      return false;
    }
    /* Files. */
    const fsCall = (FS_MODULE.test(module) || /^(fs|fsp|fse|fsPromises)$/.test(root) || (root === 'fs' && segments[1] === 'promises')) &&
      /^(readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|readdir|readdirSync|rename|renameSync|copyFile|copyFileSync|open|openSync|cp|cpSync)$/.test(name);
    const sendFile = r.response.has(root) && /^(sendFile|download|attachment)$/.test(name);
    const rooted = sendFile && call.args.some(arg => arg.some((t, i) => t.v === 'root' && isPunc(arg[i + 1], ':')));
    if ((fsCall || (sendFile && !rooted)) && first) {
      const open = this.tokens[call.open];
      this.sink('path', first, line, fsCall && open?.t === 'punc' ? open.offset : undefined);
      return true;
    }
    /* Redirects. */
    const redirect = (r.response.has(root) && name === 'redirect') || (root === 'ctx' && name === 'redirect') || (r.honoCtx.has(root) && name === 'redirect') ||
      (root === 'NextResponse' && name === 'redirect') || (root === 'Response' && name === 'redirect') ||
      (segments.length === 1 && name === 'redirect' && /^(next\/navigation|@remix-run\/node|@remix-run\/react|@remix-run\/server-runtime|react-router|react-router-dom|@sveltejs\/kit|next\/server)$/.test(module));
    if (redirect) {
      const position = /^\d/.test(String(argTokens(0)[0]?.v || '')) ? 1 : 0;
      const lead = this.lead(argTokens(position), scope, roles);
      if (lead.value && (lead.literal === null || !LOCAL_PATH_PREFIX.test(lead.literal))) { this.sink('redirect', lead.value, line); return true; }
      return false;
    }
    /* An HTML response built from what the caller sent -- or the raw text itself, which Express sends as text/html. */
    if (r.response.has(root) && /^(send|write|end)$/.test(name) && first && first.html) { this.sink('html', first, line); return true; }
    if (r.response.has(root) && name === 'send' && first && !first.object && !first.whole && /^(query string|route parameter|request header)$/.test(first.kind) && !first.built) {
      this.sink('html', { ...first, weak: true }, line); return true;
    }
    if (root === 'c' && name === 'html' && first && first.built) { this.sink('html', first, line); return true; }
    /* The DOM. */
    if ((name === 'write' || name === 'writeln') && root === 'document' && first) { this.sink('dom', first, line); return true; }
    if (name === 'insertAdjacentHTML' && args[1]) { this.sink('dom', args[1], line); return true; }
    if (/^(html|append|prepend|after|before|replaceWith)$/.test(name) && /^(\$|jQuery)$/.test(root) === false && segments.length > 1 && /^\$/.test(root) && first) { this.sink('dom', first, line); return true; }
    /* Regular expressions from input. */
    if (segments.length === 1 && name === 'RegExp' && first) { this.sink('regex', first, line); return true; }
    /* Document databases: a request's own object as the query. */
    const collectionUpdate = name === 'update' && /collection/i.test(objectName);
    if ((MONGO_METHODS.has(name) || collectionUpdate) && segments.length > 1 && first && (first.object || (first.whole && first.param === null))) {
      const mongo = /^[A-Z]/.test(root) || /collection|model|coll|users|posts|db/i.test(objectName) || /mongoose|mongodb/.test(module);
      if (mongo && (first.whole || first.param !== null || MAY_BE_RECORD.test(first.kind) || argTokens(0).some(t => t.t === 'id' && (t.v === 'body' || t.v === 'query')))) { this.sink('nosql', first.built ? null : first, line); return true; }
    }
    /* A record written as it arrived. */
    if (MASS_METHODS.has(name) && segments.length > 1) {
      const carried = args.map(value => value && (value.whole ? value : value.wholeInside)).find(Boolean);
      const hashing = segments.some(segment => /^(createHash|createHmac|createCipheriv|createDecipheriv|createSign|createVerify|hash|hmac|digest|sha\w*|md5|crc32|hasher|checksum)$/i.test(segment));
      if (carried && !hashing && !/^(Map|Set|cache|redis|localStorage|sessionStorage|headers|form|params|url|searchParams|res|response|hash|hmac|cipher|sign|verify|progress|bar|spinner|state|store|ref)$/i.test(objectName)) { this.sink('mass', carried, line); return true; }
    }
    const spread = name === 'assign' && root === 'Object' ? args.slice(1).find(value => value && value.whole) : undefined;
    if (spread) {
      this.sink('mass', spread, line); return true;
    }
    /* Deep merges and path setters with keys a caller chose. */
    if (MERGE_CALLS.test(name) && (root === '_' || root === 'lodash' || /lodash|deepmerge|merge|dot-prop|object-path|extend|defaults/.test(module) || (segments.length === 1 && /^(merge|deepMerge|deepmerge|mergeDeep|defaultsDeep)$/.test(name)))) {
      if (name === 'set' || name === 'setWith' || name === 'unset') {
        if (args[1] && args[1].param === null) { this.sink('merge', args[1], line); return true; }
        return false;
      }
      const value = args.slice(1).find(Boolean);
      if (value) { this.sink('merge', value, line); return true; }
    }
    /* Deserialisers that run what they read. */
    if (/^(unserialize|deserialize)$/.test(name) && (/node-serialize|serialize-javascript|funcster|cryo/.test(module) || /^serialize$/i.test(root)) && first) { this.sink('deserialize', first, line); return true; }
    if (name === 'load' && (root === 'yaml' || /js-yaml/.test(module)) && first && call.args.some(arg => arg.some(t => /DEFAULT_FULL_SCHEMA|FULL_SCHEMA/.test(String(t.v))))) { this.sink('deserialize', first, line); return true; }
    /* libxmljs with entity substitution switched on: parseXml(text, { noent: true }) */
    if (/^(parseXml|parseXmlString|parseXmlAsync)$/.test(name) && (/libxmljs/.test(module) || /^libxml/i.test(root)) && first &&
      call.args.slice(1).some(arg => arg.some((t, index) => t.v === 'noent' && arg[index + 2]?.v === 'true'))) { this.sink('xxe', first, line); return true; }
    void receiver;
    return false;
  }

  /* The function of this repository a call names: this file's own, a method of an object or class, or one imported from another file. */
  summaryFor(segments: readonly string[]): Summary | null {
    if (!segments.length || segments.length > 4) return null;
    const aliases = this.ctx.aliases;
    /* `this.users.find`, and Python's `services.users.find` for a module imported under its dotted name. */
    let names = segments;
    for (let size = segments.length - 1; size > 1; size -= 1) {
      const head = segments.slice(0, size).join('.');
      if (aliases.has(head) || this.ctx.imports.has(head)) { names = [head, ...segments.slice(size)]; break; }
    }
    return this.program.named(this.ctx.path, names, false, 0);
  }

  /* Whether a call gives a text back from how a page, an address or a code wrote it: true where that is known, false where only its name says so, null where nothing does. */
  undoes(segments: readonly string[], joined: string, call: CallStep): boolean | null {
    const imported = this.ctx.imports.get(segments[0] ?? '');
    const isWhole = imported?.name === '*' || imported?.name === 'default';
    const member = [...imported && !isWhole ? [imported.name] : [], ...segments.slice(imported ? 1 : 0)].join('.');
    const [as] = call.args[1] ?? [];
    if (joined === 'atob' || (joined === 'Buffer.from' && as?.t === 'str' && BYTES.has(as.v))) return true;
    const how = (imported && undoesEscape(imported.module, member)) ?? undoesEscape('', lastOf(segments));
    return how === false && segments.length === 1 ? true : how;
  }
  undone(value: FlowValue, line: number): FlowValue {
    return { ...extend(value, this.ctx.path, line, 'decoded'), cleared: A_TEXT, whole: false, wholeInside: null, uncertainHtml: false, undone: true };
  }

  /* A statement handed to the database as it came, in a function being summarised: its caller may have built it. */
  handedStatement(first: FlowValue, line: number): boolean {
    if (!this.summaryOf || first.param === null || first.built || first.sql) return false;
    this.summaryOf.sinks.push({ kind: 'sql', param: first.param, path: this.ctx.path, line, steps: first.steps.slice(1), guarded: first.guarded, undone: first.undone, statement: true });
    return true;
  }

  throughHelper(value: FlowValue, sink: SummarySink, line: number, argTokens: Tokens | null, scope: Scope, roles: Roles | null): void {
    if (sink.undone) value = { ...value, cleared: A_TEXT, undone: true };
    if (sink.uncertainHtml && (sink.kind === 'html' || sink.kind === 'dom')) value = this.htmlContext(value, line);
    if (value.cleared && value.cleared.has(sink.kind)) return;
    if (sink.kind === 'nosql' && value.param === null && !value.whole && (value.built || !MAY_BE_RECORD.test(value.kind))) return;
    /* A URL or a redirect target led by a fixed origin or a local path where it is built is not the caller's to choose. */
    if ((sink.kind === 'ssrf' || sink.kind === 'redirect') && argTokens && argTokens.length) {
      const lead = this.lead(argTokens, scope, roles);
      if (lead.literal !== null && (ABSOLUTE_PREFIX.test(lead.literal) || LOCAL_PATH_PREFIX.test(lead.literal))) return;
      if (lead.literal === null && !lead.value) return;
    }
    /* A statement the helper runs as it came is a flow once it has been built from the value. */
    const unbuilt = Boolean(sink.statement) && !value.built && !value.sql;
    if (value.param !== null && this.summaryOf) {
      /* A parameter handed on to a helper that misuses it: this function misuses it too. */
      this.summaryOf.sinks.push({ ...sink, uncertainHtml: value.uncertainHtml || sink.uncertainHtml, undone: value.undone || sink.undone, statement: unbuilt, param: value.param, steps: [...value.steps.slice(1), { path: this.ctx.path, line, role: 'propagation', note: 'passed to a function' }, ...sink.steps] });
      return;
    }
    if (this.mode !== 'flow' || unbuilt) return;
    /* A SQL helper that splices its argument into its own statement counts; one that passes it as a parameter does not. */
    const steps: Step[] = [...value.steps, { path: this.ctx.path, line, role: 'propagation', note: 'passed to a function' }, ...sink.steps];
    this.report(sink.kind, { ...value, steps, guarded: value.guarded || sink.guarded || null }, sink.path, sink.line, sink.path !== this.ctx.path ? 'file' : 'function', sink.callOffset);
  }

  sink(kind: FlowSinkKind, value: Value | undefined, line: number, callOffset?: number): void {
    if (!value) return;
    if (value.cleared && value.cleared.has(kind)) return;
    if (value.param !== null) {
      if (this.summaryOf) this.summaryOf.sinks.push({ kind, callOffset, param: value.param, path: this.ctx.path, line, steps: value.steps.slice(1), guarded: value.guarded, uncertainHtml: value.uncertainHtml, undone: value.undone });
      return;
    }
    if (this.mode !== 'flow') return;
    this.report(kind, value, this.ctx.path, line, null, callOffset);
  }

  report(kind: FlowSinkKind, value: FlowValue, path: string, line: number, viaHelper: 'function' | 'file' | null, callOffset?: number): void {
    const spec = SINKS[kind];
    const model = value.kind === 'model reply';
    let rule = spec.rule;
    let severity = spec.severity;
    if (model) {
      const modelSeverity = MODEL_SINK_SEVERITY[kind];
      if (!modelSeverity) return;
      rule = 'AI-001';
      severity = modelSeverity;
    }
    if (kind === 'prompt' && model) return;
    if (this.ctx.flows.length >= MAX_FLOWS_PER_FILE) { this.ctx.flowsTruncated = true; return; }
    const steps = value.steps.slice(0, MAX_STEPS);
    steps.push({ path, line, role: 'sink', note: `used in ${spec.label}` });
    const judgement = JUDGEMENT_SINKS.has(kind);
    const guard = value.guarded && (!value.guarded.sinks || value.guarded.sinks.has(kind)) ? value.guarded : null;
    const verdict = value.weak || guard || judgement ? 'needs-validation' : 'confirmed';
    let blocker: FlowBlocker | null = null;
    if (guard) blocker = { reason: guard.unverifiedTransform ? 'unverified-transform' : 'guarded', path: guard.path, line: guard.line };
    else if (value.weak) blocker = { reason: 'weak-source' };
    else if (judgement) blocker = { reason: kind };
    const flow = { rule, kind, severity, path, line, source: value.kind, verdict, blocker, trace: steps, viaHelper } satisfies FlowRecord;
    this.ctx.flows.push(flow);
    if (callOffset !== undefined && (rule === 'SEC-011' || rule === 'SEC-022')) {
      const sites = this.program.callSites.get(path) ?? new Map<number, FlowRecord[]>();
      const flows = sites.get(callOffset) ?? [];
      flows.push(flow);
      sites.set(callOffset, flows);
      this.program.callSites.set(path, sites);
    }
  }
}

/* ---- Lists, as far as the words of a file tell ---------------------------------------- */

/* What a request, and all that it holds, is called. */
const SENDS = /^(?:ctx|event|req|request)$/i;
/* `name = request.args["name"]`: a name for something that was sent. */
const SENT_AS = /([A-Za-z_]\w*)[ \t]{0,9}=(?!=)[^\n]{0,200}\b(?:ctx|event|req|request)\b/g;
/* `NAMES.append(name)`, `MAP[name] = 1`, `NAMES += names`: a list, and what is put into it. What stands at the beginning of a line is done once, as the program starts. */
const PUTS = /[ \t;{(]([A-Za-z_]\w*)[ \t]{0,9}(?:\.(?:append|extend|insert|update|add|push|unshift|set)\(([^\n]{0,200})|\[([^\n]{0,200}?)\][ \t]{0,9}=(?!=)|[+|]=([^\n]{0,200}))/g;
const grown = new WeakMap<object, ReadonlySet<string>>();
/* The lists of a file that something of a request is put into, as far as its words tell. */
function grownIn({ text, functions }: ContextBase): ReadonlySet<string> {
  const before = grown.get(functions);
  if (before) return before;
  const sent = new Set([...text.matchAll(SENT_AS)].map(([, name]) => name));
  const isSent = (said: string): boolean => (said.match(/(?<![.\w])[A-Za-z_]\w*/g) ?? []).some(word => SENDS.test(word) || sent.has(word));
  const found = new Set([...text.matchAll(PUTS)].flatMap(([, name, ...said]) => (name !== undefined && isSent(said.join(' ')) ? [name] : [])));
  grown.set(functions, found);
  return found;
}

/* ---- Python ------------------------------------------------------------------------ */

/* What ends a function or a turn of a loop, or answers with an error: `return`, `abort(400)`, `sys.exit(1)`, `self.fail(name)`; not `print(name)`. */
const PY_LEAVES = /^(?:return|raise|continue|break|(?:\w+\.)*(?:abort|deny|exit|_exit|fail|forbid|quit|refuse|reject)\w*\()/;
/* An arm of a condition, with its lines, and whether no other clause follows it. */
interface PyArm extends Arm { readonly body: readonly LogicalLine[]; readonly isLast: boolean }

const PY_ROUTE_DECORATOR = /^@(\w+)\.(route|get|post|put|patch|delete|api_route|websocket)$/;
const PY_AUTH_DECORATOR = /^@(login_required|jwt_required|auth\.login_required|requires_auth|token_required|permission_required|admin_required|roles_required|roles_accepted|fresh_jwt_required|authenticated|requires_login|user_passes_test|staff_member_required|api_view|permission_classes|authentication_classes)/;

/* A Python decorator or statement line read back as the text it was written as. */
function lineText(line: LogicalLine): string {
  return line.tokens.map(t => t.v).join('');
}

class PyWalker extends JsWalker {
  readonly lines: LogicalLine[];
  constructor(lines: LogicalLine[], ctx: FileContext, mode: Mode, program: Program) {
    super([], ctx, mode, program);
    this.lines = lines;
    this.inRoute = false;
  }

  override child(tokens: Tokens): PyWalker {
    const walker = new PyWalker([], this.ctx, this.mode, this.program);
    walker.tokens = tokens;
    walker.summaryOf = this.summaryOf;
    walker.sub = true;
    walker.pyRoles = this.pyRoles;
    walker.inRoute = this.inRoute;
    return walker;
  }

  /* Python's request object is a module-level name in Flask and Django's first view parameter. */
  pySource(segments: readonly string[]): Found | null {
    const root = segments[0] ?? '';
    const roles = this.pyRoles;
    if (root === 'request' || (roles && roles.request.has(root))) {
      const field = segments[1];
      const kind = entryOf(PY_REQUEST_FIELDS, field);
      if (field && kind) return { kind, whole: segments.length === 2 && ['json', 'form', 'data', 'values', 'POST'].includes(field) };
    }
    return null;
  }

  override source(segments: readonly string[]): Found | null {
    return this.pySource(segments);
  }

  run(): void {
    this.block(0, this.lines.length, new Scope(null), null, -1);
  }

  /* Statements from line `start` while their indentation is deeper than `indent`. */
  block(start: number, end: number, scope: Scope, roles: Roles | null, indent: number): number {
    let index = start;
    let decorators: LogicalLine[] = [];
    while (index < end) {
      const line = this.lines[index];
      if (!line || line.indent <= indent) return index;
      const tokens = line.tokens;
      const first = tokens[0];
      if (isPunc(first, '@')) {
        decorators.push(line);
        index += 1;
        continue;
      }
      const defAt = isWord(first, 'def') ? 0 : isWord(first, 'async') && isWord(tokens[1], 'def') ? 1 : -1;
      if (defAt >= 0) {
        const bodyEnd = this.blockEnd(index + 1, end, line.indent);
        this.pyFunction(line, defAt, index + 1, bodyEnd, scope, roles, decorators);
        decorators = [];
        index = bodyEnd;
        continue;
      }
      decorators = [];
      if (isWord(first, 'class')) {
        const bodyEnd = this.blockEnd(index + 1, end, line.indent);
        this.block(index + 1, bodyEnd, new Scope(scope), roles, line.indent);
        index = bodyEnd;
        continue;
      }
      if (isWord(first, 'if')) { index = this.pyArms(index, end, scope, roles, ['elif', 'else'], true); continue; }
      if (isWord(first, 'for') || isWord(first, 'while') || isWord(first, 'except')) { index = this.pyArms(index, end, scope, roles, ['else'], false); continue; }
      this.pyStatement(line, scope, roles);
      index += 1;
    }
    return index;
  }

  /*
   * A clause and the clauses that continue it at its indent (an if's elif
   * and else, a loop's else), each an arm: the clause's own line read in the
   * enclosing scope, its body in the arm. Covered only when an if ends in an
   * else; a loop's body and an except clause need not run at all.
   */
  pyArms(index: number, end: number, scope: Scope, roles: Roles | null, continuing: readonly string[], coverable: boolean): number {
    const indent = this.lines[index]?.indent ?? 0;
    const arms: Scope[] = [];
    let covered = false;
    let cursor = index;
    while (cursor < end) {
      const line = this.lines[cursor];
      const first = line?.tokens[0];
      if (!line || (cursor !== index && !(line.indent === indent && continuing.some(word => isWord(first, word))))) break;
      const arm = new Scope(scope, true);
      if (isWord(first, 'else')) covered = coverable;
      const bodyEnd = this.blockEnd(cursor + 1, end, indent);
      const body = this.lines.slice(cursor + 1, bodyEnd);
      const next = bodyEnd < end ? this.lines[bodyEnd] : undefined;
      const isLast = next?.indent !== indent || !continuing.some(word => isWord(next.tokens[0], word));
      const inline = this.pyClause(line, isWord(first, 'except') ? arm : scope, roles, { scope: arm, end: body.at(-1)?.line ?? line.line, body, isLast });
      if (inline) this.pyStatement(inline, arm, roles);
      this.block(cursor + 1, bodyEnd, arm, roles, indent);
      arms.push(arm);
      cursor = bodyEnd;
    }
    scope.join(arms, covered);
    return cursor;
  }

  /*
   * How far a list that is asked in a condition says something: null for all that follows, as after `if name not in KNOWN:
   * abort(400)`. What is found by `if name in REFUSED: abort(400)`, or by a test after which it goes on either way, is one
   * of the list only in the clause, and after `if name not in KNOWN: print(name)` it is not one anywhere.
   */
  pyWithin(condition: Tokens, body: readonly Tokens[], arm: PyArm): Arm | null {
    const isLeft = body.some(one => PY_LEAVES.test(one.map(({ v }) => v).join('')));
    if (!condition.some(one => isWord(one, 'not') || one.v === '!=')) return isLeft || arm.isLast ? arm : null;
    const isGiven = body.some(([first, after]) => isPunc(after, '=') && condition.some(({ v }) => v === first?.v));
    return isLeft || isGiven || !arm.isLast ? null : { scope: new Scope(arm.scope), end: arm.end };
  }

  /* A clause's own line: its condition read (and checked), its loop target or caught name bound; what follows its colon on the same line, if anything. */
  pyClause(line: LogicalLine, scope: Scope, roles: Roles | null, arm: PyArm | null = null): LogicalLine | null {
    const tokens = line.tokens;
    const first = tokens[0];
    this.tokens = tokens;
    /* The clause ends at the top-level colon; a body on the same line is a statement of its own. */
    let depth = 0;
    let colon = tokens.length;
    for (let index = 1; index < tokens.length; index += 1) {
      const token = at(tokens, index);
      if (token.t === 'punc' && '([{'.includes(token.v)) depth += 1;
      if (token.t === 'punc' && ')]}'.includes(token.v)) depth -= 1;
      if (depth === 0 && isPunc(token, ':')) { colon = index; break; }
    }
    if (isWord(first, 'if') || isWord(first, 'elif') || isWord(first, 'while')) {
      this.guard(1, colon, scope, arm && this.pyWithin(tokens.slice(1, colon), [tokens.slice(colon + 1), ...arm.body.map(one => one.tokens)], arm));
      this.expression(1, colon, scope, roles);
    } else if (isWord(first, 'for')) {
      const inAt = tokens.findIndex(t => isWord(t, 'in'));
      if (inAt > 0) {
        const value = this.expression(inAt + 1, colon, scope, roles);
        for (const token of tokens.slice(1, inAt)) if (token.t === 'id') scope.declare(token.v, value && extend(value, this.ctx.path, line.line, 'taken from a list in a loop'));
      }
    } else if (isWord(first, 'except')) {
      const bound = tokens[tokens.findIndex(t => isWord(t, 'as')) + 1];
      if (bound && bound.t === 'id' && tokens.some(t => isWord(t, 'as'))) scope.declare(bound.v, null);
    }
    return colon < tokens.length - 1 ? { tokens: tokens.slice(colon + 1).map((token, position) => ({ ...token, i: position })), line: line.line, indent: line.indent } : null;
  }

  blockEnd(start: number, end: number, indent: number): number {
    let index = start;
    while (index < end && (this.lines[index]?.indent ?? indent) > indent) index += 1;
    return index;
  }

  pyFunction(line: LogicalLine, defAt: number, start: number, end: number, scope: Scope, roles: Roles | null, decorators: readonly LogicalLine[]): void {
    const tokens = line.tokens;
    const name = tokens[defAt + 1]?.v ?? null;
    const open = defAt + 2;
    if (!isPunc(tokens[open], '(')) { this.block(start, end, new Scope(scope), roles, line.indent); return; }
    const { args } = splitArgs(tokens, open);
    const params = args.map(arg => {
      const nameToken = arg.find(t => t.t === 'id');
      const star = isPunc(arg[0], '*') || isPunc(arg[0], '**');
      const annotated = arg.map(t => t.v).join(' ');
      return { name: nameToken ? nameToken.v : null, star, depends: /\bDepends\s*\(/.test(annotated), typed: annotated };
    });
    const child = new Scope(scope);
    /* the first route decorator, as written */
    const decoratorLine = decorators.find(d => PY_ROUTE_DECORATOR.test(lineText(d).split('(')[0] ?? ''));
    const routeDecorator = decoratorLine ? lineText(decoratorLine) : undefined;
    const authDecorated = decorators.some(d => PY_AUTH_DECORATOR.test(lineText(d)));
    const inner: PyRoles = { request: new Set(), lambda: null };
    const lastLine = this.lines[end - 1]?.line ?? line.line;
    let route: FlowRoute | null = null;
    if (decoratorLine && routeDecorator && this.mode === 'flow') {
      const pathToken = decoratorLine.tokens.find(t => t.t === 'str');
      const verb = /^@\w+\.(\w+)/.exec(routeDecorator)?.[1];
      let method = verb !== undefined && verb !== 'route' && verb !== 'api_route' ? verb.toUpperCase() : 'GET';
      const methods = /methods\s*=\s*\[([^\]]*)\]/.exec(routeDecorator.replace(/'/g, '"'))?.[1];
      if (methods !== undefined) method = methods.replace(/["\s]/g, '').split(',').filter(Boolean).map(m => m.toUpperCase()).join(',') || method;
      route = { method, route: pathToken ? safeRoute(pathToken.v) || '/' : '/', path: this.ctx.path, line: line.line, framework: /FastAPI|fastapi|APIRouter/.test(this.ctx.text) ? 'fastapi' : 'flask', middleware: decorators.map(lineText), bodyStartLine: line.line, bodyEndLine: lastLine, authDecorated };
      this.ctx.routes.push(route);
    }
    const djangoView = /(^|\/)views?(\/|\.py$)/.test(this.ctx.path) && params[0]?.name === 'request';
    if (djangoView && !route && this.mode === 'flow') {
      route = { method: 'ANY', route: null, view: true, path: this.ctx.path, line: line.line, framework: 'django', middleware: decorators.map(lineText), bodyStartLine: line.line, bodyEndLine: lastLine, authDecorated };
      this.ctx.routes.push(route);
    }
    const lambda = (name === 'lambda_handler' || name === 'handler') && params[0]?.name === 'event';
    params.forEach((param, position) => {
      if (!param.name || param.name === 'self' || param.name === 'cls') return;
      let value: Value = null;
      if (this.mode === 'summary' && this.summaryOf && this.summaryOf.name === name && this.summaryOf.line === line.line) value = taint('parameter', this.ctx.path, line.line, { param: position, note: 'a parameter' });
      else if (routeDecorator && /FastAPI|fastapi|APIRouter/.test(this.ctx.text) && !param.depends && !/\b(Request|Session|BackgroundTasks|Response|WebSocket|AsyncSession|Depends)\b/.test(param.typed) && !param.star) {
        value = taint(/\bBody\b|:\s*[A-Z]\w*(Create|Update|In|Schema|Model|Payload|Request)\b/.test(param.typed) ? 'request body' : 'route parameter', this.ctx.path, line.line, { note: 'a request value enters here' });
      }
      if (param.name === 'request' && (djangoView || routeDecorator)) inner.request.add('request');
      child.declare(param.name, value);
    });
    if (lambda) inner.lambda = 'event';
    const previousRoles = this.pyRoles;
    const previousRoute = this.inRoute;
    const previousPlain = this.plainIsHtml;
    if (routeDecorator) this.plainIsHtml = !/FastAPI|fastapi|APIRouter/.test(this.ctx.text);
    this.pyRoles = { request: new Set([...(previousRoles ? previousRoles.request : []), ...inner.request]), lambda: inner.lambda || (previousRoles ? previousRoles.lambda : null) };
    this.inRoute = Boolean(routeDecorator || djangoView) || previousRoute;
    const outerEnd = this.bodyEndLine;
    this.bodyEndLine = this.lines[end - 1]?.line ?? outerEnd;
    this.block(start, end, child, roles, line.indent);
    this.bodyEndLine = outerEnd;
    this.pyRoles = previousRoles;
    this.inRoute = previousRoute;
    this.plainIsHtml = previousPlain;
  }

  pyStatement(line: LogicalLine, scope: Scope, roles: Roles | null): void {
    const tokens = line.tokens;
    const first = tokens[0];
    this.tokens = tokens;
    if (isWord(first, 'return')) {
      const value = this.expression(1, tokens.length, scope, roles);
      noteReturn(this.summaryOf, value);
      if (value && value.html && !value.weak && this.inRoute) this.sink('html', value, line.line);
      /* Text a Flask view returns is served as HTML: the caller's words in it, with no markup to show it, are a lead to confirm. */
      else if (value && !value.html && !value.object && !value.whole && this.inRoute && this.plainIsHtml && /^(query string|request body|request header|cookie|route parameter|request URL|request path)$/.test(value.kind)) this.sink('html', { ...value, weak: true }, line.line);
      return;
    }
    if (isWord(first, 'if') || isWord(first, 'elif') || isWord(first, 'while') || isWord(first, 'for')) {
      const inline = this.pyClause(line, scope, roles);
      if (inline) this.pyStatement(inline, scope, roles);
      return;
    }
    if (isWord(first, 'with')) {
      const asAt = tokens.findIndex(t => isWord(t, 'as'));
      const stop = asAt > 0 ? asAt : tokens.length - 1;
      const value = this.expression(1, stop, scope, roles);
      const bound = tokens[asAt + 1];
      if (asAt > 0 && bound && bound.t === 'id') scope.declare(bound.v, value);
      return;
    }
    if (first && first.t === 'kw' && ['import', 'from', 'pass', 'break', 'continue', 'global', 'nonlocal', 'raise', 'try', 'except', 'finally', 'else', 'assert', 'del'].includes(first.v)) {
      if (first.v === 'raise' || first.v === 'assert') this.expression(1, tokens.length, scope, roles);
      return;
    }
    /* Assignment: targets = value, at the top level. */
    let depth = 0;
    for (let index = 0; index < tokens.length; index += 1) {
      const token = at(tokens, index);
      if (token.t === 'punc' && '([{'.includes(token.v)) depth += 1;
      if (token.t === 'punc' && ')]}'.includes(token.v)) depth -= 1;
      if (depth === 0 && token.t === 'punc' && ['=', '+=', ':='].includes(token.v)) {
        const value = this.expression(index + 1, tokens.length, scope, roles);
        const targets = tokens.slice(0, index);
        /* d['k'] = x, d[k] = x, o.k = x: the container takes the value. */
        const holder = targets[0];
        if (holder && holder.t === 'id' && holder.v !== 'self' && (isPunc(targets[1], '[') || isPunc(targets[1], '.'))) {
          const key = keyOf(targets);
          this.store(scope, holder.v, key, token.v === '=' ? value : merge(this.held(scope, [holder.v, key ?? '[]']), value), line.line);
          return;
        }
        /* a: int = x -- annotation; a, b = x -- tuple */
        const colon = targets.findIndex(t => isPunc(t, ':'));
        const names = (colon >= 0 ? targets.slice(0, colon) : targets).filter((t, i, all) => t.t === 'id' && !isPunc(all[i - 1], '.') && !isPunc(all[i + 1], '.') && !isPunc(all[i + 1], '['));
        /* obj[key] = value with a caller-chosen key: prototype pollution has no Python twin; nothing to do. */
        for (const target of names) {
          const previous = scope.lookup(target.v);
          let next: Value | undefined = value && extend(value, this.ctx.path, line.line, value.built ? 'built into a string' : 'assigned to a variable');
          if (token.v === '+=') next = merge(previous, next) || previous;
          scope.assign(target.v, next);
        }
        const only = names.length === 1 ? names[0] : undefined;
        if (only && token.v === '=') this.literalFields(only.v, index + 1, tokens.length, scope, roles, true);
        return;
      }
    }
    this.expression(0, tokens.length, scope, roles);
  }

  override evaluate(start: number, stop: number, scope: Scope, roles: Roles | null): Value {
    const tokens = this.tokens;
    let result: Value = null;
    let concat = false;
    let sawString = false;
    let percent = false;
    let index = start;
    while (index < stop) {
      const token = tokens[index];
      if (!token) break;
      if (isWord(token, 'lambda')) {
        const colon = tokens.findIndex((t, i) => i > index && isPunc(t, ':'));
        index = colon > 0 ? colon + 1 : index + 1;
        continue;
      }
      if (token.t === 'tpl') {
        let value: Value = null;
        for (const expr of token.exprs) value = merge(value, this.child(expr).expression(0, expr.length, scope, roles));
        if (value) {
          const text = token.parts.join(' ');
          value = { ...value, built: true, sql: value.sql || SQL_WORDS.test(text), html: value.html || HTML_TEXT.test(text), whole: false };
        }
        result = merge(result, value);
        sawString = true;
        index += 1;
        continue;
      }
      if (token.t === 'str') {
        sawString = true;
        /* "...".format(x) and "..." % x */
        if (isPunc(tokens[index + 1], '.') && tokens[index + 2]?.v === 'format' && isPunc(tokens[index + 3], '(')) {
          const { args, close } = splitArgs(tokens, index + 3);
          let value: Value = null;
          for (const arg of args) value = merge(value, this.subExpression(arg, scope, roles));
          if (value) value = { ...value, built: true, sql: SQL_WORDS.test(token.v) || value.sql, html: HTML_TEXT.test(token.v) || value.html, whole: false };
          result = merge(result, value);
          index = close + 1;
          continue;
        }
        index += 1;
        continue;
      }
      if (isPunc(token, '+')) { concat = true; index += 1; continue; }
      if (isPunc(token, '%') && isStr(tokens[index - 1])) { percent = true; index += 1; continue; }
      if (token.t === 'id') {
        const chain = readChain(tokens, index, stop);
        if (chain) {
          result = merge(result, this.chain(chain, scope, roles));
          index = Math.max(chain.end, index + 1);
          continue;
        }
      }
      if (isPunc(token, '(') || isPunc(token, '[') || isPunc(token, '{')) {
        const close = matching(tokens, index);
        const value = this.expression(index + 1, close, scope, roles);
        result = merge(result, value && isPunc(token, '{') ? { ...value, whole: false, object: true } : value);
        index = close + 1;
        continue;
      }
      index += 1;
    }
    if (result && sawString && (concat || percent)) {
      const text = literalText(tokens.slice(start, stop));
      result = { ...result, built: true, sql: result.sql || SQL_WORDS.test(text), html: result.html || HTML_TEXT.test(text), whole: false };
    }
    return result;
  }

  /* A keyword argument's value, or a positional one, evaluated on its own. */
  subExpression(arg: Tokens, scope: Scope, roles: Roles | null): Value {
    const tokens = arg[0]?.t === 'id' && isPunc(arg[1], '=') ? arg.slice(2) : arg;
    return this.child(tokens).expression(0, tokens.length, scope, roles);
  }

  override argValue(arg: Tokens | undefined, scope: Scope, roles: Roles | null): Value {
    if (!arg || !arg.length) return null;
    if (isPunc(arg[0], '**')) {
      const value = this.subExpression(arg.slice(1), scope, roles);
      return value && { ...value, spreadKw: true };
    }
    return this.subExpression(arg, scope, roles);
  }

  override call(segments: readonly string[], call: CallStep | TaggedStep, receiver: Value, scope: Scope, roles: Roles | null): CallResult {
    if (call.tagged) return { value: null };
    const name = lastOf(segments);
    const line = call.line || 0;
    const root = segments[0] ?? '';
    const objectName = segments.length > 1 ? segments[segments.length - 2] ?? '' : '';
    const args = call.args.map(arg => this.argValue(arg, scope, roles));
    const kept = this.container(segments, call, args, scope, roles, line);
    if (kept) return kept;
    const kw = (key: string): Token[] | null => {
      const arg = call.args.find(a => a[0]?.t === 'id' && a[0].v === key && isPunc(a[1], '='));
      return arg || null;
    };
    const positional = call.args.map((arg, i) => ({ arg, value: args[i] ?? null })).filter(entry => !(entry.arg[0]?.t === 'id' && isPunc(entry.arg[1], '=')) && !isPunc(entry.arg[0], '**'));
    const first = positional[0] ? positional[0].value : null;
    const firstTokens = positional[0] ? positional[0].arg : [];
    const joined = segments.join('.');
    /* request.get_json(), request.args.get('x') */
    if (root === 'request' || (this.pyRoles && this.pyRoles.request && this.pyRoles.request.has(root))) {
      if (name === 'get_json' && segments.length === 2) return { value: taint('request body', this.ctx.path, line, { whole: true }) };
      if (receiver && /^(get|getlist|to_dict|items|values|keys)$/.test(name)) return { value: extend(receiver, this.ctx.path, line, 'read from the request') };
    }
    if (receiver && name === 'get' && this.pyRoles && this.pyRoles.lambda && root === this.pyRoles.lambda) return { value: receiver };
    /* Model replies. */
    if (MODEL_CHAINS.test(joined) || (/^(invoke|ainvoke|predict|run|generate)$/.test(name) && /^(llm|chain|model|agent|chat|qa|pipeline)$/i.test(objectName))) {
      return { value: taint('model reply', this.ctx.path, line, { note: 'a language model’s reply enters here' }) };
    }
    const how = /^(UUID|int|float|bool|len)$/.test(name) || joined === 'str.isdigit' ? SAFE : sanitising(name, objectName, '', joined);
    if (how) return { value: this.sanitisedCall(how, () => this.summaryFor(segments), args, receiver, null, line, scope, roles) };
    const report = (kind: FlowSinkKind, value: Value | undefined): CallResult => { this.sink(kind, value, line); return { value: null }; };
    /* SQL: cursor.execute(built_string, params) */
    if (/^(execute|executemany|executescript|raw|exec_driver_sql)$/.test(name) && segments.length > 1 && first) {
      if (first.sql || (first.built && SQL_WORDS.test(literalText(firstTokens)))) return report('sql', first);
      if (/^text$/.test(root)) return report('sql', first);
      if (this.handedStatement(first, line)) return { value: null };
    }
    if (name === 'text' && (root === 'sqlalchemy' || segments.length === 1) && first && first.built) return report('sql', first);
    /* Shell. */
    if ((joined === 'os.system' || joined === 'os.popen' || joined === 'commands.getoutput' || joined === 'subprocess.getoutput' || joined === 'subprocess.getstatusoutput') && first) return report('command', first);
    if (root === 'subprocess' && /^(run|call|Popen|check_output|check_call)$/.test(name) && first) {
      const shell = kw('shell');
      if (shell && !shell.some(t => t.v === 'False')) return report('command', first);
    }
    /* Code. */
    if (segments.length === 1 && (name === 'eval' || name === 'exec') && first) return report('code', first);
    /* Templates. */
    if ((name === 'render_template_string' || (name === 'Template' && /^(jinja2|Template|mako|string)$/.test(root)) || (joined === 'jinja2.Template')) && first) return report('template', first);
    if ((name === 'from_string' && /env|environment/i.test(objectName)) && first) return report('template', first);
    /* Outbound requests. */
    if ((/^(requests|httpx|aiohttp|urllib3|session|client|http)$/.test(root) && /^(get|post|put|patch|delete|head|request|options|urlopen)$/.test(name)) || name === 'urlopen' || joined === 'urllib.request.urlopen') {
      const target = name === 'request' ? positional[1] : positional[0];
      if (target && target.value) {
        const lead = leadingLiteral(target.arg);
        if (lead === null || !(ABSOLUTE_PREFIX.test(lead) || LOCAL_PATH_PREFIX.test(lead))) return report('ssrf', target.value);
      }
      return { value: null };
    }
    /* Files. */
    if ((segments.length === 1 && name === 'open') || /^(codecs|io|os)\.open$|^(pathlib\.)?Path$/.test(joined) || /^(send_file|FileResponse)$/.test(name) || /^os\.(remove|unlink|rmdir|listdir|makedirs)$/.test(joined) || /^shutil\.(rmtree|copy|copyfile|move)$/.test(joined) || (name === 'read_text' || name === 'read_bytes' || name === 'write_text') && receiver) {
      const value = first || receiver;
      if (value) return report('path', value);
    }
    if (name === 'Path' && first) return { value: extend(first, this.ctx.path, line, 'made a path') };
    const joinedPart = joined === 'os.path.join' ? args.find(Boolean) : undefined;
    if (joinedPart) return { value: extend(joinedPart, this.ctx.path, line, 'joined into a path') };
    /* Redirects. */
    if ((name === 'redirect' || name === 'HttpResponseRedirect' || name === 'RedirectResponse') && first) {
      const lead = leadingLiteral(firstTokens);
      if (lead === null || !LOCAL_PATH_PREFIX.test(lead)) return report('redirect', first);
      return { value: null };
    }
    /* HTML. */
    if ((name === 'Markup' || name === 'mark_safe') && first) return report('html', first);
    if (/^(make_response|HttpResponse|HTMLResponse)$/.test(name) && first && first.html) return report('html', first);
    /* Deserialisers. */
    if ((/^(pickle|cPickle|_pickle|marshal|dill|shelve)$/.test(root) && /^loads?$/.test(name)) || joined === 'jsonpickle.decode' || joined === 'yaml.unsafe_load') {
      if (first) return report('deserialize', first);
    }
    if (joined === 'yaml.load' && first) {
      const loader = kw('Loader');
      if (!loader || !loader.some(t => /Safe|CSafe|Base/.test(t.v))) return report('deserialize', first);
    }
    /* lxml with a parser that resolves entities, loads DTDs or fetches from the network; xml.sax with external entities on */
    if (((/^(fromstring|XML|parse|fromstringlist|parseString)$/.test(name) && /(^|\.)(etree|objectify|sax|lxml|minidom|pulldom)(\.|$)/.test(joined)) || (/^(parse|feed)$/.test(name) && segments.length === 2 && /make_parser\s*\(/.test(this.ctx.text || ''))) && first &&
      /XMLParser\s*\([^)]*(resolve_entities\s*=\s*True|load_dtd\s*=\s*True|no_network\s*=\s*False)|feature_external_ges\s*,\s*(True|1)/.test(this.ctx.text || '') &&
      !/defusedxml/.test(this.ctx.text || '')) return report('xxe', first);
    /* Regular expressions. */
    if (root === 're' && /^(compile|search|match|fullmatch|findall|finditer|sub|split)$/.test(name) && first) return report('regex', first);
    /* Document databases. */
    if (MONGO_METHODS.has(name) && segments.length > 1 && first && (first.whole || first.object)) return report('nosql', first);
    /* Records written as they arrived: Model(**request.json), Model.objects.create(**data). */
    const spread = args.find(value => value && value.spreadKw && value.whole);
    if (spread && (/^[A-Z]/.test(root) || /^(create|update|update_or_create|get_or_create|insert|add)$/.test(name))) return report('mass', spread);
    /* Helpers. */
    const summary = this.summaryFor(segments);
    if (summary) return { value: this.throughSummary(summary, args, null, line, scope, roles, false) };
    if (receiver) return { value: isPutBack(name, call.args) ? this.undone(receiver, line) : extend(receiver, this.ctx.path, line, 'transformed') };
    const any = args.find(Boolean);
    /* `html.unescape(name)`, `unquote(name)`, `base64.b64decode(name)`. */
    if (any && undoesEscape('', name) !== null) return { value: this.undone(any, line) };
    if (any && segments.length === 1 && !/^(print|len|isinstance|type|jsonify|render_template|url_for|abort|log|logger|range|enumerate|zip|sorted)$/.test(name)) return { value: extend(any, this.ctx.path, line, 'passed through a function') };
    if (any && joined === 'json.loads') return { value: any };
    if (any && /^(dumps|join|format|lower|upper|strip|replace|split|encode|decode|unquote|unquote_plus)$/.test(name)) return { value: extend(any, this.ctx.path, line, 'transformed') };
    return { value: null };
  }

  override chain(chain: Chain, scope: Scope, roles: Roles | null): Value {
    const segments = chain.segments;
    const line = this.tokens[chain.end - 1]?.line ?? 0;
    let value: Value = null;
    const found = this.pySource(segments);
    if (found) value = taint(found.kind, this.ctx.path, line, { whole: found.whole });
    else if (this.pyRoles && this.pyRoles.lambda && segments[0] === this.pyRoles.lambda) {
      /* event['body'] */
      value = null;
    } else value = this.held(scope, segments);
    for (const call of chain.calls) {
      if (call.computed) {
        const key = this.tokens.slice(call.open + 1, call.close);
        const only = key.length === 1 ? key[0] : undefined;
        if (this.pyRoles && this.pyRoles.lambda && segments[0] === this.pyRoles.lambda && isStr(only) && /^(body|queryStringParameters|pathParameters|headers)$/.test(only.v)) {
          value = taint(entryOf(REQUEST_FIELDS, only.v) || 'request body', this.ctx.path, line);
        }
        this.expression(call.open + 1, call.close, scope, roles);
        continue;
      }
      const result = this.call(segments.slice(0, call.index + 1), call, value, scope, roles);
      value = result ? result.value : value;
    }
    return value;
  }
}

/* ---- The program: every file, summaries across them -------------------------------- */

const JS_FILE = /\.(m?js|cjs|jsx|ts|tsx|mts|cts)$/;
const PY_FILE = /\.py$/;
const EXT_ORDER = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.tsx', '/index.js', '/index.jsx'];

function normalise(parts: readonly string[]): string {
  const out: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') out.pop();
    else out.push(part);
  }
  return out.join('/');
}

export type CallSites = Map<string, Map<number, FlowRecord[]>>;

class Program {
  readonly callSites: CallSites = new Map();
  readonly files: Map<string, ReadableFile>;
  readonly contexts: Map<string, FileContext>;
  readonly summaries: Map<string, Summary>;
  readonly inProgress: Set<string>;
  hops: number;
  constructor(files: readonly ReadableFile[]) {
    this.files = new Map();
    for (const file of files) this.files.set(file.path, file);
    this.contexts = new Map();
    this.summaries = new Map();
    this.inProgress = new Set();
    this.hops = 0;
  }

  resolve(from: string, specifier: string): string | null {
    const dir = from.split('/').slice(0, -1);
    let base;
    if (specifier.startsWith('.')) base = normalise([...dir, ...specifier.split('/')]);
    else if (/^[@~]\//.test(specifier)) {
      const rest = specifier.slice(2);
      for (const prefix of ['', 'src/', 'app/']) {
        const found = this.find(normalise([...prefix.split('/'), ...rest.split('/')]));
        if (found) return found;
      }
      return null;
    } else return null;
    return this.find(base);
  }
  find(base: string): string | null {
    for (const ext of EXT_ORDER) {
      const candidate = `${base}${ext}`;
      if (this.files.has(candidate)) return candidate;
    }
    const stripped = base.replace(/\.(js|jsx|mjs)$/, '');
    if (stripped !== base) for (const ext of ['.ts', '.tsx']) if (this.files.has(`${stripped}${ext}`)) return `${stripped}${ext}`;
    return null;
  }
  resolvePython(from: string, module: string): string | null {
    const relative = /^\.+/.exec(module)?.[0];
    let parts;
    if (relative !== undefined) {
      const up = relative.length;
      const dir = from.split('/').slice(0, -1);
      parts = [...dir.slice(0, Math.max(0, dir.length - (up - 1))), ...module.slice(up).split('.').filter(Boolean)];
    } else parts = module.split('.');
    const base = parts.join('/');
    for (const candidate of [`${base}.py`, `${base}/__init__.py`]) if (this.files.has(candidate)) return candidate;
    /* A top-level package under src/ or app/. */
    for (const prefix of ['src/', 'app/', 'backend/', 'server/', 'api/']) {
      if (this.files.has(`${prefix}${base}.py`)) return `${prefix}${base}.py`;
    }
    return null;
  }

  context(path: string): FileContext | null {
    const known = this.contexts.get(path);
    if (known) return known;
    const file = this.files.get(path);
    if (!file) return null;
    let ctx: FileContext;
    if (JS_FILE.test(path)) {
      ctx = { ...fileContext(file, this), language: 'javascript', tokens: lexJs(file.text) };
      ctx.bindings = jsImports(ctx.tokens, ctx);
      jsExports(ctx.tokens, ctx);
      jsFunctions(ctx.tokens, ctx);
    } else if (PY_FILE.test(path)) {
      ctx = { ...fileContext(file, this), language: 'python', lines: lexPython(file.text) };
      pyImports(ctx.lines, ctx);
      pyFunctions(ctx.lines, ctx);
    } else return null;
    this.contexts.set(path, ctx);
    return ctx;
  }

  /*
   * The function a dotted name means in a file. `exported` is true when the
   * name is what another file imports: it is read through this file's exports
   * first. A name can be the file's own function, a method of an object or a
   * class it defines (`users.find`, `Users.find`), an instance of one, or
   * something the file imports or re-exports, which is followed there.
   */
  named(path: string, names: readonly string[], exported: boolean, depth: number): Summary | null {
    const ctx = this.context(path);
    const first = names[0];
    if (!ctx || first === undefined || depth > 4) return null;
    let head = first;
    const rest = names.slice(1);
    if (exported && ctx.language === 'javascript') {
      const own = ctx.exportsMap.get(head) ?? (head === 'default' ? ctx.aliases.get('default') : undefined);
      if (own !== undefined) head = own;
      else if (head === 'default') return null;
      else if (!ctx.functions.has(names.join('.')) && !ctx.aliases.has(head) && !ctx.imports.has(head)) {
        /* export * from './users' */
        for (const [key, entry] of ctx.imports) {
          const target = key.startsWith(`${RE_EXPORT}*`) ? this.resolve(path, entry.module) : null;
          const found = target ? this.named(target, names, true, depth + 1) : null;
          if (found) return found;
        }
        return null;
      }
    }
    head = ctx.aliases.get(head) ?? head;
    const own = this.summaryOfLocal(ctx, path, [head, ...rest].join('.'));
    if (own) return own;
    const imported = ctx.imports.get(head);
    if (!imported) return null;
    if (ctx.language === 'python') {
      /* from services import users: a module of the package, or a name in it. */
      const module = imported.name === '*' ? null : this.resolvePython(path, `${imported.module}${imported.module.endsWith('.') ? '' : '.'}${imported.name}`);
      if (module && rest.length) return this.named(module, rest, true, depth + 1);
      const target = this.resolvePython(path, imported.module);
      const inner = imported.name === '*' ? rest : [imported.name, ...rest];
      return target && inner.length ? this.named(target, inner, true, depth + 1) : null;
    }
    const target = this.resolve(path, imported.module);
    if (!target) return null;
    /* A whole module is its named exports, or what it exports as one thing; a default import is the other way round. */
    const whole = imported.name === '*' || imported.name === 'default';
    const candidates = !whole ? [[imported.name, ...rest]] : imported.name === '*' ? [rest, ['default', ...rest]] : [['default', ...rest], rest];
    for (const candidate of candidates) {
      const found = candidate.length ? this.named(target, candidate, true, depth + 1) : null;
      if (found) return found;
    }
    return null;
  }
  summaryOfLocal(ctx: FileContext, path: string, local: string | null): Summary | null {
    if (!local) return null;
    const key = `${path}#${local}`;
    const known = this.summaries.get(key);
    if (known) return known;
    if (this.inProgress.has(key)) return null;
    const entry = ctx.functions.get(local);
    if (!entry) return null;
    this.inProgress.add(key);
    const summary: Summary = { sinks: [], returns: new Set(), returned: new Map(), fn: 'fn' in entry ? entry.fn : undefined, name: 'py' in entry ? entry.name : local, line: 'py' in entry ? entry.line : undefined, shift: 'py' in entry ? entry.shift ?? 0 : 0 };
    if (ctx.language === 'javascript' && 'fn' in entry) {
      const walker = new JsWalker(ctx.tokens, { ...ctx, flows: [], routes: [], handlerHints: new Map(), namedHandlers: new Map() }, 'summary', this);
      walker.summaryOf = summary;
      walker.enterFunction(entry.fn, new Scope(null), null, local);
    } else if (ctx.language === 'python' && 'py' in entry) {
      const walker = new PyWalker(ctx.lines, { ...ctx, flows: [], routes: [] }, 'summary', this);
      walker.summaryOf = summary;
      const line = ctx.lines[entry.lineIndex];
      if (line) {
        const defAt = isWord(line.tokens[0], 'def') ? 0 : 1;
        const end = walker.blockEnd(entry.lineIndex + 1, ctx.lines.length, line.indent);
        walker.pyFunction(line, defAt, entry.lineIndex + 1, end, new Scope(null), null, []);
      }
    }
    this.inProgress.delete(key);
    entry.summary = summary;
    this.summaries.set(key, summary);
    this.hops += 1;
    return summary;
  }
}

/*
 * Every flow in a set of files. `files` are { path, text, client } with the
 * text already read; nothing here reads anything else.
 */
/*
 * Server code first when there is a time limit: what a caller reaches is
 * what an audit cut short should already have followed. Browser code last.
 */
const SERVER_PATH = /(^|\/)(api|server|servers|routes?|routers?|controllers?|handlers?|middlewares?|functions|backend|actions)\/|(^|\/)(server|app|main|index|routes?|router|api)\.(m?[jt]sx?|cjs|py)$|(^|\/)route\.(m?[jt]sx?)$|\.server\./;
const traceRank = (file: ReadableFile): number => (file.client ? 2 : SERVER_PATH.test(file.path) ? 0 : 1);

export interface FlowOptions {
  readonly maxBytes?: number;
  readonly deadline?: number;
  readonly heapCeiling?: number;
  readonly now?: () => number;
  readonly heapUsed?: () => number;
}
export interface FlowStats {
  semantic?: Semantic.SemanticStats;
  javascript: number;
  python: number;
  go: number;
  java: number;
  php: number;
  functions: number;
  routes: number;
  flows: number;
  helpers: number;
  cut: number;
  failed?: number;
  deep?: number;
  truncated?: number;
  limit?: 'time' | 'memory' | null;
}
export type TracedFlowRecord = FlowRecord | Flow;
export type TracedRoute = FlowRoute | CFamilyReading['routes'][number];
export interface FlowReading {
  readonly semanticSites?: readonly Semantic.SemanticSite[];
  readonly semanticLeads?: readonly Semantic.SemanticLead[];
  readonly flows: TracedFlowRecord[];
  readonly routes: TracedRoute[];
  readonly settled: Settled[];
  readonly stats: FlowStats;
}

/*
 * `options.deadline` is a clock time after which no further file is
 * started, and `options.heapCeiling` a heap size in bytes past which none
 * is either. The files not reached are counted as `cut`, never guessed at,
 * `stats.limit` says which bound stopped the trace, and what was traced is
 * reported as it would have been. The output keeps the files' own order
 * whichever order they were walked in, so a run with room to spare is the
 * same run without a limit.
 */
function isReadable(file: FlowFile): file is ReadableFile {
  return typeof file.text === 'string';
}

let semanticPass: typeof Semantic.analyseSemanticFlows | undefined;

/* Keep the synchronous audit API, including native and source-free compiled workers.
 * Resolve only our own sibling. No file or module name comes from the audited tree. */
function loadSemanticPass(): typeof Semantic.analyseSemanticFlows {
  if (semanticPass) return semanticPass;
  const native = fileURLToPath(import.meta.resolve('./uranus-ts-analysis.ts'));
  const runtime = import.meta.url.endsWith('.ts') ? native : native.replace(/\.ts$/, '.js');
  const implementation: typeof Semantic = createRequire(import.meta.url)(runtime);
  semanticPass = implementation.analyseSemanticFlows;
  return semanticPass;
}

export function analyseFlows(files: readonly FlowFile[], options: FlowOptions = {}): FlowReading {
  const maxBytes = options.maxBytes || 512 * 1024;
  const readable = files.filter(isReadable);
  const sources = readable.filter(file => (JS_FILE.test(file.path) || PY_FILE.test(file.path)) &&
    file.text.length <= maxBytes && !/\.min\.js$|\.d\.ts$/.test(file.path));
  /* Go, Java and PHP are read by their own tracer, under the same limits. */
  const cfamily = readable.filter(file => CFAMILY_FILE.test(file.path) && file.text.length <= maxBytes);
  const deadline = options.deadline !== undefined && Number.isFinite(options.deadline) ? options.deadline : Infinity;
  const ceiling = options.heapCeiling !== undefined && Number.isFinite(options.heapCeiling) ? options.heapCeiling : Infinity;
  const clock = typeof options.now === 'function' ? options.now : Date.now;
  const heapUsed = typeof options.heapUsed === 'function' ? options.heapUsed : () => getHeapStatistics().used_heap_size;
  let limit: 'time' | 'memory' | null = null;
  const late = () => {
    if (!limit && deadline !== Infinity && clock() > deadline) limit = 'time';
    if (!limit && ceiling !== Infinity && heapUsed() > ceiling) limit = 'memory';
    return Boolean(limit);
  };
  const lexical = analyseLexicalFlows(files, sources, cfamily, maxBytes, late);
  const { routes, settled, stats } = lexical;
  const jsSources = sources.filter(file => JS_FILE.test(file.path));
  const semantic = jsSources.some(file => mayContainSemanticSink(file.text)) ? loadSemanticPass()(jsSources, lexical.flows, late, MAX_FLOWS_PER_FILE, lexical.callSites) : null;
  if (semantic) stats.semantic = semantic.stats;
  const flows = dedupe(semantic?.flows ?? lexical.flows);
  stats.routes = routes.length;
  stats.flows = flows.length;
  stats.helpers = flows.filter(flow => flow.viaHelper).length;
  if (stats.cut || (semantic && !semantic.stats.complete && limit)) stats.limit = limit;
  return { flows, routes, settled, stats, ...(semantic && { semanticLeads: semantic.leads, semanticSites: semantic.sites }) };
}

/* Release token trees and per-function caches before constructing the compiler project. */
function analyseLexicalFlows(files: readonly FlowFile[], sources: ReadableFile[], cfamily: ReadableFile[], maxBytes: number, late: () => boolean) {
  const program = new Program(sources);
  const stats: FlowStats = { javascript: 0, python: 0, go: 0, java: 0, php: 0, functions: 0, routes: 0, flows: 0, helpers: 0, cut: 0 };
  const counted = new Map<string, { language: FileContext['language']; functions: number }>();
  /* Summaries for every local function first, so a call reads its callee's summary. */
  for (const file of sources) {
    if (late()) break;
    const ctx = program.context(file.path);
    if (!ctx) continue;
    stats[ctx.language] += 1;
    counted.set(file.path, { language: ctx.language, functions: ctx.functions.size });
    stats.functions += ctx.functions.size;
    for (const name of ctx.functions.keys()) program.summaryOfLocal(ctx, file.path, name);
  }
  /* Go, Java and PHP are server code: traced before the browser code is walked. */
  let other: Pick<CFamilyReading, 'flows' | 'routes'> & { readonly settled?: CFamilyReading['settled'] } = { flows: [], routes: [] };
  if (cfamily.length) {
    try {
      const reading = analyseCFamily(cfamily, { late, maxBytes });
      other = reading;
      for (const key of ['go', 'java', 'php', 'functions', 'cut'] as const) stats[key] += reading.stats[key] || 0;
      if (reading.stats.truncated) stats.truncated = reading.stats.truncated;
      if (reading.stats.failed) stats.failed = (stats.failed || 0) + reading.stats.failed;
    } catch {
      stats.failed = (stats.failed || 0) + cfamily.length;
    }
  }
  const order = sources.map((file, index) => ({ file, index })).sort((a, b) => traceRank(a.file) - traceRank(b.file) || a.index - b.index);
  const walked: (FileContext | undefined)[] = new Array(sources.length);
  for (const { file, index } of order) {
    if (!counted.has(file.path) || late()) {
      /* A file summarised but not walked was not traced: it is counted as cut, not as read. */
      const summarised = counted.get(file.path);
      if (summarised) { stats[summarised.language] -= 1; stats.functions -= summarised.functions; }
      stats.cut += 1;
      continue;
    }
    const ctx = program.context(file.path);
    if (!ctx) continue;
    const flowCtx: FileContext = { ...ctx, flows: [], routes: [], settled: [], client: file.client };
    try {
      if (flowCtx.language === 'javascript') {
        jsRoutes(flowCtx.tokens, flowCtx);
        fileRoutes(flowCtx.tokens, flowCtx);
        const walker = new JsWalker(flowCtx.tokens, flowCtx, 'flow', program);
        walker.walk(0, flowCtx.tokens.length, new Scope(null), null);
      } else {
        const walker = new PyWalker(flowCtx.lines, flowCtx, 'flow', program);
        walker.run();
      }
    } catch {
      /* A file the walker cannot follow is reported as read but not traced. */
      stats.failed = (stats.failed || 0) + 1;
      continue;
    }
    /* Followed, but with expressions nested past what the walker reads: said, not hidden. */
    if (flowCtx.flowsTruncated) stats.truncated = (stats.truncated || 0) + 1;
    if (flowCtx.tooDeep) stats.deep = (stats.deep || 0) + 1;
    for (const route of flowCtx.routes) {
      const { bodyStart, bodyEnd, bodyStartLine, bodyEndLine } = route;
      if (flowCtx.language === 'javascript' && typeof bodyStart === 'number' && typeof bodyEnd === 'number') {
        route.startLine = flowCtx.tokens[bodyStart]?.line ?? route.line;
        route.endLine = flowCtx.tokens[bodyEnd]?.line ?? route.line;
      }
      if (flowCtx.language === 'python' && bodyStartLine !== undefined && bodyEndLine !== undefined) {
        route.bodyText = flowCtx.lines.filter(l => l.line >= bodyStartLine && l.line <= bodyEndLine).map(l => l.tokens.map(t => (t.t === 'tpl' ? t.parts.join(' ') : t.v)).join(' ')).join('\n');
        route.startLine = bodyStartLine;
        route.endLine = bodyEndLine;
      }
      route.uses = flowCtx.uses || [];
    }
    walked[index] = flowCtx;
  }
  let flows: TracedFlowRecord[] = [];
  let routes: TracedRoute[] = [];
  /* names a check settled, with the lines over which it holds: what makes a pattern lead on them moot */
  const settled: Settled[] = [...(other.settled || [])];
  for (const flowCtx of walked) {
    if (!flowCtx) continue;
    routes.push(...flowCtx.routes);
    flows.push(...flowCtx.flows);
    for (const entry of flowCtx.settled || []) settled.push({ path: flowCtx.path, ...entry });
  }
  if (other.flows.length || other.routes.length) {
    /* In the files' own order, whichever tracer read them. */
    const position = new Map(files.map((file, index) => [file.path, index]));
    const byFile = (a: { readonly path: string }, b: { readonly path: string }): number => (position.get(a.path) ?? 0) - (position.get(b.path) ?? 0);
    flows = [...flows, ...other.flows].sort(byFile);
    routes = [...routes, ...other.routes].sort(byFile);
  }
  return { flows, routes, settled, stats, callSites: program.callSites };
}

/* A flow something holds back: another on the same line speaks for the line before it does. */
const heldBack = (flow: TracedFlowRecord): boolean => flow.blocker?.reason === 'path-contained' || flow.blocker?.reason === 'sandboxed-frame';
/* One flow per rule and sink line: several sources into one call are one finding with the first trace. */
function dedupe<T extends TracedFlowRecord>(flows: readonly T[]): T[] {
  const seen = new Map<string, T>();
  for (const flow of flows) {
    const key = `${flow.rule}\0${flow.path}\0${flow.line}`;
    const existing = seen.get(key);
    if (!existing || (existing.verdict !== 'confirmed' && flow.verdict === 'confirmed') || (heldBack(existing) && !heldBack(flow))) seen.set(key, flow);
  }
  return [...seen.values()];
}
