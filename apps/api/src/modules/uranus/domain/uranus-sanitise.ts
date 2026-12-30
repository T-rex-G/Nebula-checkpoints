/*
 * What each kind of sanitiser guarantees, for both flow engines.
 *
 * A sanitiser makes a value safe for a context, not for every context: a URL
 * component still carries the quote that ends a SQL string, escaped HTML is
 * still a shell command, a file's bare name is still markup. A contract
 * names the sinks a sanitised value is cleared for; every other sink still
 * counts it as the caller's.
 */

import type { Language, Step } from './uranus-cfamily.ts';

/* Every sink either engine reports. */
export type SanitisedSink = 'sql' | 'command' | 'code' | 'ssrf' | 'path' | 'redirect' | 'dom' | 'html' | 'template' | 'regex' | 'nosql' | 'merge' | 'mass' | 'deserialize' | 'xxe' | 'prompt';

const ALL_SINKS: readonly SanitisedSink[] = ['sql', 'command', 'code', 'ssrf', 'path', 'redirect', 'dom', 'html', 'template', 'regex', 'nosql', 'merge', 'mass', 'deserialize', 'xxe', 'prompt'];
/* A contract is written as what the sanitiser leaves dangerous; it clears the rest. */
const clearedExcept = (...dangerous: SanitisedSink[]): ReadonlySet<SanitisedSink> => new Set(ALL_SINKS.filter(kind => !dangerous.includes(kind)));
export const CONTRACTS = Object.freeze({
  /* Percent-encoding: no markup, no path separator, no scheme -- but quotes, parentheses and `*` survive. */
  urlComponent: clearedExcept('sql', 'command', 'code', 'regex'),
  /* Entity-escaping or markup cleaning: safe to show, nothing else. */
  html: clearedExcept('sql', 'command', 'code', 'path', 'ssrf', 'redirect', 'regex', 'template', 'deserialize'),
  /* A bare file name: no directory, and nothing else promised. */
  fileName: clearedExcept('sql', 'command', 'code', 'html', 'dom', 'regex', 'template'),
  /* A path held inside a directory. */
  path: clearedExcept('sql', 'command', 'code', 'html', 'dom', 'regex', 'template', 'ssrf', 'redirect'),
  shell: clearedExcept('sql', 'code', 'html', 'dom', 'path', 'ssrf', 'redirect', 'regex', 'template', 'deserialize'),
  sql: clearedExcept('command', 'code', 'html', 'dom', 'path', 'ssrf', 'redirect', 'regex', 'template', 'deserialize'),
  regex: clearedExcept('sql', 'command', 'code', 'html', 'dom', 'path', 'ssrf', 'redirect', 'template', 'deserialize'),
  quote: clearedExcept('sql', 'code', 'regex'),
  /* A destination checked: where a request or a redirect may go, nothing about what the text may break. */
  url: clearedExcept('sql', 'command', 'code', 'html', 'dom', 'path', 'regex', 'template', 'deserialize')
});
export type Contract = ReadonlySet<SanitisedSink>;
/* What a name, the object it is called on, or the module it came from says a sanitiser is for. */
export function contextOf(text: string): Contract | null {
  if (/html|xss|dom|purif|markup|xml|entit|bleach/i.test(text)) return CONTRACTS.html;
  if (/sql|mysql|postgres|sqlite|ident|literal/i.test(text)) return CONTRACTS.sql;
  if (/shell|shlex|cmd|command/i.test(text)) return CONTRACTS.shell;
  if (/regex|regexp/i.test(text)) return CONTRACTS.regex;
  if (/filename|basename/i.test(text)) return CONTRACTS.fileName;
  if (/path|file|dir|folder|inside|within|join/i.test(text)) return CONTRACTS.path;
  if (/url|uri|host|origin|redirect|link|domain|public|https/i.test(text)) return CONTRACTS.url;
  return null;
}
export function bothCleared(a: Contract | null, b: Contract | null): Contract | null {
  if (!a || !b) return null;
  const both = new Set([...a].filter(kind => b.has(kind)));
  return both.size ? both : null;
}

/* ---- JavaScript and Python ------------------------------------------------------- */

/*
 * Sanitisers, by what each one guarantees.
 *
 * A sanitiser makes a value safe for a context, not for every context: a URL
 * component still carries the quote that ends a SQL string, escaped HTML is
 * still a shell command, a file's bare name is still markup. A name that
 * says "sanitise", "clean" or "validate" guarantees nothing by itself.
 * So a call is read one of four ways:
 *
 *  - its result is safe whatever went in -- a number, a boolean, a hash, a
 *    count, a verdict, a schema's parsed output: the value ends there;
 *  - it encodes or checks for one context (by what it is, or by what its name
 *    or its library says it is for): the value goes on, cleared for the
 *    sinks that context covers and for no others;
 *  - it only claims to sanitise, and this repository defines it: its body is
 *    read like any helper's, and what it returns is as safe as the body made
 *    it -- a flow through it is a lead to confirm, not a certainty;
 *  - it only claims to sanitise and its body cannot be read: it is taken at
 *    its word, as before.
 */
const SAFE_RESULT = /^(parseInt|parseFloat|Number|Boolean|BigInt|isNaN|isFinite|isValid\w*|hash\w*|digest|createHash|compare\w*|bcrypt\w*|argon2\w*|uuid\w*|randomUUID|safeParse|parseAsync|safeParseAsync|toNumber|toInteger|toInt|int|float|bool|slugify|test|includes|startsWith|endsWith|indexOf|lastIndexOf|has|some|every|count\w*|exists|size|toFixed|len|isdigit|isnumeric|isalnum|abs|round|floor|ceil|max|min|typeof|format_number|UUID|uuid4|urlsafe_b64encode)$/;
/* Names that claim to sanitise, check or make safe. */
const CLAIMS_SAFE = /^(escape\w*|htmlEscape|sanitiz\w*|sanitis\w*|purify|clean\w*|validate\w*|verify\w*|assertPublic\w*|assertSafe\w*|assertAllowed\w*|assertTrusted\w*|assertHttps\w*|requireHttps\w*|requireSafe\w*|ensureSafe\w*|toSafe\w*|safeUrl|safePath|safeJoin|safe_join|normali[sz]eSafe\w*|resolveInside|within\w*|quote|quote_plus|urlencode|encodeURIComponent|basename|extname|secure_filename|mark_safe_escape)$/;
const SQL_OBJECT = /^(mysql|mysql2|connection|conn|pool|db|client|pg|knex|sequelize|sqlstring|SqlString)$/;
export type Sanitising =
  | { readonly safe: true }
  | { readonly contract: Contract }
  | { readonly claims: true };
/* How a call sanitises, if it does: `joined` is the whole dotted callee, `module` where its root was imported from. */
export const SAFE: Sanitising = Object.freeze({ safe: true });
export function sanitising(name: string, objectName: string, module: string, joined: string): Sanitising | null {
  if (SAFE_RESULT.test(name)) return SAFE;
  if (joined === 're.escape' || name === 'escapeRegExp' || name === 'escapeRegex') return { contract: CONTRACTS.regex };
  if (joined === 'shlex.quote') return { contract: CONTRACTS.shell };
  if (joined === 'html.escape' || joined === 'bleach.clean' || name === 'htmlEscape') return { contract: CONTRACTS.html };
  if (name === 'encodeURIComponent' || name === 'quote_plus' || name === 'urlencode') return { contract: CONTRACTS.urlComponent };
  if (name === 'basename' || name === 'extname' || name === 'secure_filename') return { contract: CONTRACTS.fileName };
  if (!CLAIMS_SAFE.test(name)) return null;
  if (/^escape_?string$/i.test(name)) return { contract: CONTRACTS.sql };
  if (name === 'escape' || name === 'quote') {
    if (SQL_OBJECT.test(objectName)) return { contract: CONTRACTS.sql };
    const told = contextOf(`${objectName} ${module}`);
    if (told) return { contract: told };
    /* A quote nothing places is urllib's or shlex's, safe for either's context; an escape nothing places is an HTML escape, as lodash's, markupsafe's and escape-html's are. */
    return { contract: name === 'quote' ? CONTRACTS.quote : CONTRACTS.html };
  }
  const told = contextOf(name) || contextOf(`${objectName} ${module}`);
  if (told) return { contract: told };
  return { claims: true };
}
/* JavaScript contracts are positive lists. An import proves the declared API
 * under its default configuration; optional policies and dynamic dispatch do
 * not establish the same transformation. These models never load a package. */
const JS_HTML: Contract = new Set(['html', 'dom']);
const JS_PATH: Contract = new Set(['path']);
const JS_SQL: Contract = new Set(['sql']);
const JS_REGEX: Contract = new Set(['regex']);
const JS_INTRINSIC_NUMBER = /^(?:parseInt|parseFloat|Number|Boolean|BigInt|isNaN|isFinite|Number\.(?:parseInt|parseFloat|isFinite|isInteger|isNaN|isSafeInteger)|Math\.(?:abs|round|floor|ceil|min|max|trunc))$/;

export function jsIntrinsic(callee: string): Sanitising | null {
  if (JS_INTRINSIC_NUMBER.test(callee)) return SAFE;
  return callee === 'encodeURIComponent' ? { contract: JS_HTML } : null;
}

/* What each library calls what escapes a text for a page, and what gives the text back; `default` for a library that is the one function itself. */
interface PageNames { readonly escapes: ReadonlySet<string>; readonly undoes: ReadonlySet<string> }
const names = (escapes: readonly string[], undoes: readonly string[]): PageNames => ({ escapes: new Set(escapes), undoes: new Set(undoes) });
const [ESCAPES, UNDOES, BY_NAME] = [names(['default'], []), names([], ['default']), names(['escape'], ['unescape'])];
const DECODERS = ['decode', 'decodeHTML', 'decodeHTMLAttribute', 'decodeHTMLStrict', 'decodeXML', 'decodeXMLStrict'];
const PAGE_LIBRARIES: ReadonlyMap<string, PageNames> = new Map([
  ['escape-html', ESCAPES], ['lodash.escape', ESCAPES], ['lodash/escape', ESCAPES], ['lodash.unescape', UNDOES], ['lodash/unescape', UNDOES], ['unescape', UNDOES], ['decode-uri-component', UNDOES],
  ['lodash', BY_NAME], ['lodash-es', BY_NAME], ['underscore', BY_NAME], ['validator', BY_NAME], ['html-escaper', BY_NAME], ['querystring', names([], ['unescape'])], ['node:querystring', names([], ['unescape'])],
  ['he', names(['escape', 'encode'], ['unescape', 'decode'])], ['ent', names(['encode'], ['decode'])], ['html-entities', names(['encode'], ['decode', 'decodeEntity'])], ['escape-goat', names(['htmlEscape'], ['htmlUnescape'])],
  ['entities', names(['escape', 'escapeUTF8', 'escapeText', 'escapeAttribute', 'encodeHTML', 'encodeXML'], DECODERS)], ['entities/decode', names([], DECODERS)]
]);
export const escapesPage = (module: string, member: string): boolean => PAGE_LIBRARIES.get(module)?.escapes.has(member || 'default') === true;
/* What a function says of itself by its name, whoever wrote it: `decodeEntities`, `htmlUnescape`, `unquote_plus`, `b64decode`; not `decoder`. */
const SAYS_UNDOES = /^(?:(?:html|xml|ur[il]|(?:standard_|urlsafe_)?(?:b|base)\d\d)?_?(?:decode|unescape|unquote)(?!(?:rs?|d)$)\w*|unhexlify|fromhex)$/i;
/* Whether a function gives a text back from how it was written for a page or an address: true of a library that is known, false where its name alone says so, null where nothing does. */
export function undoesEscape(module: string, member: string): boolean | null {
  if (PAGE_LIBRARIES.get(module)?.undoes.has(member || 'default')) return true;
  return SAYS_UNDOES.test(member.slice(member.lastIndexOf('.') + 1)) ? false : null;
}
/* `Buffer.from(text, "base64")`: the bytes that letters and digits stand for may be any. */
export const BYTES: ReadonlySet<string> = new Set(['base64', 'base64url', 'hex']);
/* A sign as an escape writes it, `&lt;`, `%3c`, or any of them, `&(\w+);`, `&#(\d+);`; not the tags that `&lt;(b|i)&gt;` names, and not an `&` that begins none, `&(?!\w+;)`. */
const WRITTEN_SIGN = /^(?:&(?:lt|#0*60|#x0*3c);?\??|%3c|&#?x?(?:\[|\((?!\?!)|\\[wd])[^]*;\??\)?|%[([][^]*)$/i;
/* One of those that may be a `<`: `lt`, `\d`, `[0-9a-f]`; not `&(?:quot|#39);`. */
const MAY_BEGIN_TAG = /lt|60|3c|\\[wd]|\[/i;
/* Whether `text.replace(sought, by)` puts back signs that an escape wrote in another way: with a `<` or with what was found, `$1`, and with no escape of its own. */
export const putsBack = (sought: string, by: string | null): boolean => WRITTEN_SIGN.test(sought) && MAY_BEGIN_TAG.test(sought) && (by === null || (/[<$\\]/.test(by) && !/^(?:&|%|\\u)/.test(by)));

export function jsExportTransform(module: string, member: string): { contract: Contract } | { conditional: Contract } | null {
  if (escapesPage(module, member)) return { contract: JS_HTML };
  /* The active policy, argument type, quoting mode or filesystem root would be additional evidence. */
  if ((module === 'sanitize-html' && member === '') || (module === 'dompurify' && member === 'sanitize')) return { conditional: JS_HTML };
  if (/^(?:node:)?path(?:\/(?:posix|win32))?$/.test(module) && /^(?:(?:posix|win32)\.)?(?:basename|extname)$/.test(member)) return { conditional: JS_PATH };
  if (/^(?:mysql|mysql2|sqlstring)$/.test(module) && member === 'escape') return { conditional: JS_SQL };
  if ((module === 'escape-string-regexp' && member === '') || (module === 'lodash' && member === 'escapeRegExp')) return { conditional: JS_REGEX };
  return null;
}

/* A character encoder can protect a text node. Markup around an insertion
 * must itself establish a text context. The bounded grammar also admits a
 * double-quoted query value following a fixed relative path. */
const TEXT_TAGS = /<\/?(?:a|article|b|br|dd|div|dl|dt|em|h[1-6]|i|li|ol|p|section|small|span|strong|td|th|tr|ul)(?: (?:class|id)="[A-Za-z0-9 _-]+")*\s*\/?>/gi;
export function htmlTextPieces(parts: readonly string[]): boolean {
  if (!parts.length || parts.some(part => part.length > 4096)) return false;
  const stripsTags = (part: string) => !/[<>]/.test(part.replace(TEXT_TAGS, ''));
  if (parts.every(stripsTags)) return true;
  const [prefix, suffix] = parts;
  if (parts.length !== 2 || !prefix || !suffix) return false;
  const open = prefix.lastIndexOf('<');
  const close = suffix.indexOf('>');
  if (open < 0 || close < 0 || !stripsTags(prefix.slice(0, open)) || !stripsTags(suffix.slice(close + 1))) return false;
  const inLocalUrl = /^<(?:a|area|img|form|button|input) (?:href|src|action|formaction)="\/(?![\/\\])[A-Za-z0-9/_.~-]*[?#][A-Za-z0-9&;=_.%~-]*$/i;
  return inLocalUrl.test(prefix.slice(open)) && /^[A-Za-z0-9&;=_.%#~-]*"\s*\/?$/.test(suffix.slice(0, close));
}
export function jsTransformName(name: string): boolean {
  return SAFE_RESULT.test(name) || CLAIMS_SAFE.test(name);
}

/* What both engines' values share, as far as sanitising goes. */
interface Sanitisable {
  steps: Step[];
  cleared?: Contract | null;
  whole: boolean;
}
/*
 * A value a sanitiser returned: still the caller's, now safe for the sinks
 * the contract covers as well as any it already was. Said in the trace even
 * where the value entered on this same line: a reader must see that it was
 * sanitised, and that it was not enough.
 */
export function sanitised<V extends Sanitisable>(value: V, contract: Contract, path: string, line: number, note: string, limit: number): V {
  const steps: Step[] = [...value.steps, { path, line, role: 'propagation', note: contract === NOTHING_LEFT ? 'decoded' : note }];
  if (contract === NOTHING_LEFT) return { ...value, steps: steps.slice(0, limit), cleared: null, whole: false };
  return { ...value, steps: steps.slice(0, limit), cleared: value.cleared ? new Set([...value.cleared, ...contract]) : contract, whole: false };
}
/* The contract of what gives a text back from how a sanitiser wrote it, or a page, an address or a code: whatever was known of it holds no more. */
const NOTHING_LEFT: Contract = new Set();
/* What still holds of such a text for the JavaScript and Python tracer: that it is a text, and no record that a database would take for a question. */
export const A_TEXT: Contract = new Set(['nosql']);
/* How safe a summarised function left a parameter it returns; `undone` where it gave the text back from how it was written, so that nothing holds that its caller knew. */
export interface Returned<G> { cleared: Contract | null; guarded: G | null; built: boolean; sql: boolean; html: boolean; uncertainHtml?: boolean; undone?: boolean }
/* A summarised function returns one of its parameters: remember how safe every return left it. */
export function noteReturn<G>(summary: { readonly returns: Set<number>; readonly returned: Map<number, Returned<G>> } | null | undefined, value: (Returned<G> & { param: number | null }) | null): void {
  if (!summary || !value || value.param === null) return;
  const before = summary.returned.get(value.param);
  summary.returns.add(value.param);
  summary.returned.set(value.param, before
    ? { cleared: bothCleared(before.cleared, value.cleared), guarded: before.guarded && value.guarded, built: before.built || value.built, sql: before.sql || value.sql, html: before.html || value.html, uncertainHtml: before.uncertainHtml || value.uncertainHtml, undone: before.undone || value.undone }
    : { cleared: value.cleared, guarded: value.guarded, built: value.built, sql: value.sql, html: value.html, uncertainHtml: value.uncertainHtml, undone: value.undone });
}
/* What a call to a summarised function returns to its caller: the argument, as safe as the function's body left it; one that only claims to sanitise leaves a check to be confirmed. */
export function returnedThrough<G, V extends Returned<G>>(value: V, left: Returned<G> | undefined, claimed: G | null): V {
  const known = left?.undone ? null : value.cleared;
  const cleared = left && left.cleared ? new Set([...(known || []), ...left.cleared]) : known;
  /* A statement or a page the function built around the argument is still built when it comes back. */
  const shape = left ? { built: value.built || left.built, sql: value.sql || left.sql, html: value.html || left.html, uncertainHtml: value.uncertainHtml || left.uncertainHtml, undone: value.undone || left.undone } : null;
  return { ...value, ...shape, cleared, guarded: value.guarded || (left && left.guarded) || claimed };
}
/* An argument as its tokens. */
type Said = readonly { readonly t: string; readonly v: string; readonly src?: string }[];
/* `text.replace(/&lt;/g, "<")`, by its tokens. */
export function isPutBack(name: string, args: readonly Said[]): boolean {
  if (name !== 'replace' && name !== 'replaceAll') return false;
  const [sought, by] = args.map(([only, ...more]) => (more.length ? undefined : only));
  const pattern = sought?.t === 're' ? /^\/([^]*)\/[a-z]*$/.exec(sought.src ?? '')?.[1] : undefined;
  const text = sought?.t === 'str' ? sought.v : pattern;
  return text !== undefined && putsBack(text, by?.t === 'str' ? by.v : null);
}
/*
 * `x.replace(/[^A-Za-z0-9_-]/g, '')`: every match of a class that keeps only
 * letters, digits, underscore and hyphen, replaced by nothing a sink can
 * misread. What is left carries nothing of the caller's that matters.
 */
export function isAllowListReplace(name: string, args: readonly Said[]): boolean {
  if ((name !== 'replace' && name !== 'replaceAll') || args.length !== 2) return false;
  const pattern = args[0]?.length === 1 ? args[0][0] : undefined;
  const filler = args[1]?.length === 1 ? args[1][0] : undefined;
  if (!pattern || pattern.t !== 're' || !filler || filler.t !== 'str' || !/^[A-Za-z0-9_-]*$/.test(filler.v)) return false;
  const source = pattern.src || '';
  /* A range, `A-Z`, is three of the signs too: each is taken one way alone, for of two ways to read each of thirty ranges none came to an end. */
  return /^\/\[\^(?:[A-Za-z0-9_-]|\\[wd-])+\]\+?\/[gimsuy]*$/.test(source) && /g/.test(source.slice(source.lastIndexOf('/')));
}

/* ---- Go, Java and PHP ----------------------------------------------------------- */

/* Calls whose result no longer carries what the caller wrote in a dangerous form. */
export const SANITISERS: Readonly<Record<Language, RegExp>> = Object.freeze(Object.assign(Object.create(null), {
  go: /^(Atoi|ParseInt|ParseUint|ParseFloat|ParseBool|Itoa|FormatInt|Base|EscapeString|QueryEscape|PathEscape|HTMLEscapeString|JSEscapeString|Parse|ParseUUID|MustParse|len|cap|int|int8|int16|int32|int64|uint|uint8|uint16|uint32|uint64|float32|float64|bool|Contains|HasPrefix|HasSuffix|EqualFold|Compare|Index|Count|Match|MatchString|IsAbs|Hash|Sum256|Sum|Equal|ConstantTimeCompare|NewString|Sprint\w*Int)$/,
  java: /^(parseInt|parseLong|parseDouble|parseFloat|parseBoolean|valueOf|fromString|escapeHtml\w*|escapeXml\w*|escapeEcmaScript|escapeJava|htmlEscape\w*|encodeForHTML\w*|encodeForSQL|encodeForURL|encodeForOS|encode|getName|normalize|isValid\w*|matches|equals\w*|contains|startsWith|endsWith|length|size|isEmpty|hashCode|sanitize\w*|clean|toInt|toLong|UUID|compare\w*)$/,
  php: /^(intval|floatval|boolval|abs|round|ceil|floor|count|strlen|mb_strlen|is_numeric|is_int|ctype_digit|ctype_alnum|ctype_alpha|htmlspecialchars|htmlentities|strip_tags|e|esc_html|esc_attr|esc_url|esc_sql|sanitize_\w+|filter_var|filter_input|escapeshellarg|escapeshellcmd|basename|realpath|urlencode|rawurlencode|addslashes|mysqli_real_escape_string|real_escape_string|quote|pg_escape_string|pg_escape_literal|password_hash|hash|md5|sha1|crc32|in_array|array_key_exists|isset|empty|preg_match|str_contains|str_starts_with|uniqid|json_encode|number_format|date|strtotime|checkdate|max|min)$/
}));

/*
 * The calls of each language that make a value safe for one context only.
 * The value goes on, cleared for the sinks its contract covers; and for
 * none after a call that gives the text back from how one of them wrote it.
 */
const CONTEXT_SANITISERS: Readonly<Record<Language, readonly (readonly [RegExp, Contract])[]>> = Object.freeze(Object.assign(Object.create(null), {
  go: [
    [/^(UnescapeString|QueryUnescape|PathUnescape|Unquote|DecodeString)$/, NOTHING_LEFT],
    [/^(EscapeString|HTMLEscapeString|JSEscapeString)$/, CONTRACTS.html],
    [/^(QueryEscape|PathEscape)$/, CONTRACTS.urlComponent],
    [/^Base$/, CONTRACTS.fileName]
  ],
  java: [
    [/^(unescape(Html|Xml|EcmaScript|Java)\w*|htmlUnescape|decode)$/, NOTHING_LEFT],
    [/^(escapeHtml\w*|escapeXml\w*|escapeEcmaScript|escapeJava|htmlEscape\w*|encodeForHTML\w*|clean)$/, CONTRACTS.html],
    [/^encodeForSQL$/, CONTRACTS.sql],
    [/^encodeForURL$/, CONTRACTS.urlComponent],
    [/^encodeForOS$/, CONTRACTS.shell]
  ],
  php: [
    [/^(urldecode|rawurldecode|base64_decode|hex2bin|quoted_printable_decode|stripslashes|stripcslashes|html_entity_decode|htmlspecialchars_decode)$/, NOTHING_LEFT],
    [/^(htmlspecialchars|htmlentities|strip_tags|e|esc_html|esc_attr|sanitize_(text_field|textarea_field|email|user|url|option|meta|term_field|post_field|comment_cookies))$/, CONTRACTS.html],
    [/^(esc_sql|addslashes|mysqli_real_escape_string|real_escape_string|quote|pg_escape_string|pg_escape_literal)$/, CONTRACTS.sql],
    [/^(escapeshellarg|escapeshellcmd)$/, CONTRACTS.shell],
    [/^(basename|sanitize_file_name)$/, CONTRACTS.fileName],
    [/^(urlencode|rawurlencode)$/, CONTRACTS.urlComponent],
    [/^esc_url(_raw)?$/, CONTRACTS.url]
  ]
}));
/* The contract of a context sanitiser, by its name -- and, for a name that only says "sanitise" or "encode", by what it is called on. */
export function contractOf(language: Language, name: string, segments: readonly string[]): Contract | null {
  for (const [pattern, contract] of CONTEXT_SANITISERS[language]) if (pattern.test(name)) return contract;
  if (language === 'java' && name === 'encode' && segments.includes('URLEncoder')) return CONTRACTS.urlComponent;
  if (language === 'java' && /^sanitize\w*$/.test(name)) return contextOf(segments.join(' '));
  return null;
}
