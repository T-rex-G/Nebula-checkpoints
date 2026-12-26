/*
 * The credential pass (ADR-120): Quasar's detectors over every text the broker releases to a scan, named under a key the
 * control plane lends for the scanned asset alone.
 *
 * The engine runs the same detectors (SCR-001), but it names a credential by its place, so a decision made about one value
 * stands for the next value put there, and it says nothing when its search of a file was cut. With a key, each credential
 * of a file is one finding, named by a keyed fingerprint of the file, the detector and the value: the same credential is
 * the same finding in every scan of the asset, a replaced one is another, and nobody without the key can test a guess
 * against it. For the files this pass searched, its findings stand in place of the engine's.
 *
 * It also looks where the engine's selection does not: keystores and password databases, named by their kind and never
 * opened, and the text files that hold keys by name (KEY_FILES), within a share of the scan's budget kept for them.
 *
 * What leaves this file is the detector's name, the kind of credential in words, the path, the lines and counts: never the
 * value, a part of it, its length, a digest of it, a line of the source, or the key. Nothing is tried against a service.
 *
 * Without a key in the claim there is no pass, and the scan publishes what the engine found, as before.
 */
import { setImmediate as breathe } from 'node:timers/promises';
import { isUtf8 } from 'node:buffer';
import { isSha256Hex } from '../../../../../../packages/contracts/src/ids.ts';
import {
  DETECTION_ENGINE_VERSION, MAX_CANDIDATES_PER_FILE, MAX_MATCHES_PER_FILE, MAX_OCCURRENCES_PER_CANDIDATE, RULES_VERSION, detectInPath, detectInText, fingerprintFor, plausibleSecret,
  type DetectedCandidate, type DetectionResult, type Location
} from '../../quasar/domain.ts';
import { EXCLUDED_DIR, EXCLUDED_FILE, LIMITS, baseName, extensionOf, isTestPath, type AuditLimits } from '../domain/audit-files.ts';
import { assurance, describe } from '../domain/audit-findings.ts';
import { secretFindings, type SecretHit } from '../domain/audit-secrets.ts';
import { suppression } from '../domain/audit-text.ts';
import { AUDIT_PORTS, selectFiles } from './audit-engine.ts';
import type { AuditReader } from './audit-repository.ts';
import { isObject, type SecretMark } from './scan-findings.ts';
import { KEYED_ID, SECRET_RULE } from './scan-secret-ids.ts';

/* The key a claim lends, an HMAC-SHA256 in hexadecimal, and which master it was made from. */
export interface ExposureKey {
  readonly key: string;
  readonly keyId: string;
}
/*
 * The name of its master, eight of them: "0a1b2c3d" matches; "0A1B2C3D" and "0a1b2c" do not.
 * https://regex101.com/?flavor=javascript&regex=%5E%5B0-9a-f%5D%7B8%7D%24&testString=0a1b2c3d%0A0A1B2C3D%0A0a1b2c
 */
const KEY_ID = /^[0-9a-f]{8}$/;
export function exposureOf(claim: Readonly<Record<string, unknown>>): ExposureKey | null {
  const { exposure } = claim;
  if (!isObject(exposure)) return null;
  const { key, keyId } = exposure;
  return typeof key === 'string' && isSha256Hex(key) && typeof keyId === 'string' && KEY_ID.test(keyId) ? { key, keyId } : null;
}

/*
 * The scheme a scan's credentials are named and found under: this key, these detectors, and which files the pass reads. Two
 * scans compare only under one scheme (nv-authority-pg findings.rs), so a new detector or another key never reads as a
 * credential fixed. A pass that reads other files, or lists others, is another PASS_VERSION: the second lists what test
 * files hold in its issuer's form, and reads their key files.
 */
const PASS_VERSION = 2;
export const schemeOf = ({ keyId }: ExposureKey): string => `xs1:${keyId}:r${RULES_VERSION}:e${DETECTION_ENGINE_VERSION}:p${PASS_VERSION}`;
/* The fingerprint's own versions stay 1 whatever the detectors' are: a decision about a credential outlives an update of them. */
const FINGERPRINT_VERSION = 1;

/*
 * The text files that hold a key or a registry credential by their name, which the engine's selection leaves out. Only names
 * whose contents one of the detectors reads: a .netrc or .pgpass password is of no recognisable form, so reading it would
 * say nothing.
 */
const KEY_EXTENSIONS: ReadonlySet<string> = new Set(['pem', 'key', 'p8', 'ppk']);
const KEY_FILES: ReadonlySet<string> = new Set(['id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', '.npmrc', '.pypirc', '.dockercfg', '.dockerconfigjson', '.git-credentials']);
/* The largest file the scan reads (audit-files.ts maxFileBytes): a key file past it is counted as not read. */
const KEY_FILE_BYTES = LIMITS.maxFileBytes;
/* A slide deck also ends in .key: one larger than this (64 KiB) is no key, and is not counted as a key file left unread. */
const SLIDES = 'key';
const SLIDES_BYTES = 65_536;
/* What the pass may keep of the budget for them: at most a tenth of what is left, and one batch of the broker's (scans.rs, BATCH_BLOBS and BATCH_BYTES, 4 MiB). */
export interface Share {
  readonly files: number;
  readonly bytes: number;
}
const BATCH_FILES = 100;
const BATCH_BYTES = 4_194_304;
const BUDGET_PART = 10;
export const keyFileShare = (left: Share): Share => ({
  files: Math.min(BATCH_FILES, Math.floor(left.files / BUDGET_PART)), bytes: Math.min(BATCH_BYTES, Math.floor(left.bytes / BUDGET_PART))
});
/* The most credentials one pass keeps: the plane takes no more findings of a scan (scans.rs, MAX_FINDINGS), and a tree made of them must not fill this process. */
export const MAX_CREDENTIALS = 5000;

/* What the pass counted, as the plane keeps it (nv-control-plane scans.rs, SECRET_COUNTS). */
export interface SecretCoverage {
  readonly scheme: string;
  /* Files searched, and files whose credentials were not all found or kept: past the detectors' bounds, or this pass's. */
  readonly read: number;
  readonly truncated: number;
  /* What is not a finding: credentials the source itself waives (nv-audit-ignore), and those in test files that may be made up, or a store there, known by name only. */
  readonly waived: number;
  readonly inTestPaths: number;
  /* Key files read, and those that were not: past the share, past the time, or not text. */
  readonly keyFiles: number;
  readonly keyFilesNotRead: number;
}
/* The last is no gap in what was read: something that looks like a credential was found and is counted, not listed. */
export const SECRET_LIMITS = Object.freeze({ truncated: 'secrets_truncated', notRead: 'secrets_files_not_read', notListed: 'secrets_not_listed' } as const);

interface Entry {
  readonly path: string;
  readonly sha: string;
  readonly size: number | null;
}
const entryOf = (entry: { readonly path: string; readonly sha?: unknown; readonly size?: unknown }): Entry =>
  ({ path: entry.path, sha: String(entry.sha), size: Number.isSafeInteger(entry.size) ? Number(entry.size) : null });
/* Vendored, built and minified files are not the repository's own, for this pass as for the engine. */
const own = ({ path }: Entry): boolean => !EXCLUDED_DIR.test(path) && !EXCLUDED_FILE.test(path);
const holdsKeys = ({ path, size }: Entry): boolean =>
  (KEY_EXTENSIONS.has(extensionOf(path)) || KEY_FILES.has(baseName(path))) && !(extensionOf(path) === SLIDES && size !== null && size > SLIDES_BYTES);
const readable = ({ size }: Entry): boolean => size !== null && size <= KEY_FILE_BYTES;
const byPath = (a: Entry, b: Entry): number => Number(a.path > b.path) - Number(a.path < b.path);
/* The key files the share has room for, in path order. */
const within = (entries: readonly Entry[], share: Share): string[] => entries.reduce((kept: { readonly paths: string[]; readonly bytes: number }, { path, size }) => {
  const bytes = kept.bytes + (size ?? 0);
  return kept.paths.length < share.files && bytes <= share.bytes ? { paths: [...kept.paths, path], bytes } : kept;
}, { paths: [], bytes: 0 }).paths;

/*
 * The engine's own judgement of a credential (audit-secrets.ts): its severity and kind in words, and nothing for a
 * connection string to the machine itself. The engine asks that of the whole line a URL stands on; here it is asked of
 * the credential's own address, so another URL beside it, or a package named @redis/client, decides nothing. It is not told
 * the path, for it judges nothing in a test file; this pass does (`telling`).
 */
const FIRST_PLACE: readonly Location[] = Object.freeze([Object.freeze({ line: 1, column: 1 })]);
function hitsOf(candidate: DetectedCandidate, address = ''): SecretHit[] {
  const file = { path: '', text: address, ext: '', base: '' };
  const [hit] = secretFindings(file, { ...AUDIT_PORTS, detectSecrets: () => [{ ...candidate, occurrences: FIRST_PLACE }] });
  return hit ? candidate.occurrences.map(({ line }) => ({ ...hit, line })) : [];
}

/* A keystore is known by its name: what is in it, and whether it still matters, is for its owner to see. */
const NOT_OPENED = Object.freeze({
  verdict: 'needs-validation', evidence: 'pattern',
  blocker: 'The file is named as a store of keys or passwords. It was not opened, so what it holds is not known.',
  check: 'Open it and see whether it holds a private key or a password that is still in use. If it does, replace them; if not, remove the file.'
});

/*
 * A text searched to its end. The detectors try to decode the first 200 runs of a file that could be base64, and a
 * lockfile's checksums, a list of ids or of long paths are more than that, none of which decodes to text. When that is
 * all that stopped the search, it is made again in two: the text as written, with nothing decoded, and then only the runs
 * that decode to text, each at its place, with everything else blank.
 * A run of 24 or more, or one character of a line: "c2VjcmV0OiBub3QgYSByZWFsIG9uZQ==" matches as one, "a-b" as three.
 * https://regex101.com/?flavor=javascript&regex=%28%3F%3C%21%5BA-Za-z0-9%2B%2F_-%5D%29%5BA-Za-z0-9%2B%2F%5D%7B24%2C%7D%3D%7B0%2C2%7D%28%3F%21%5BA-Za-z0-9%2B%2F%3D_-%5D%29%7C%5B%5E%5Cr%5Cn%5D&testString=a-b
 */
const RUN_OR_CHARACTER = /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=_-])|[^\r\n]/g;
/* An upper-case letter, which base64 of any text has: "Zm9v" matches, a hex checksum does not. https://regex101.com/?flavor=javascript&regex=%5BA-Z%5D&testString=Zm9v */
const UPPER = /[A-Z]/;
const decodable = (run: string): boolean => run.length > 1 && UPPER.test(run) && isUtf8(Buffer.from(run, 'base64'));
function detect(text: string): Pick<DetectionResult, 'candidates' | 'truncated'> {
  const first = detectInText({ text });
  if (!first.truncated || first.matchCount >= MAX_MATCHES_PER_FILE || first.candidates.length >= MAX_CANDIDATES_PER_FILE) return first;
  const written = detectInText({ text, decode: false });
  const encoded = detectInText({ text: text.replace(RUN_OR_CHARACTER, run => (decodable(run) ? run : ' '.repeat(run.length))) });
  return { truncated: encoded.truncated, candidates: [...written.candidates, ...encoded.candidates] };
}

/*
 * What a match holds. A detector's match is not always the credential: a URL's runs on to the next space, over any other
 * URL on the way; a named variable's stops at the first character its expression does not take; a private key's is its
 * header, the same for every key. So the credential is read from the file, from where the match starts to where its writer
 * ended it. `named` is what the finding's name is made from; `bare` is the credential alone, by which two detectors that
 * know one credential name it once; `address` is a URL's host, by which one to this machine is told; `more` says there may
 * be another credential here that was not named; `hollow` says a key's header stands with no key after it.
 * Where the end cannot be told, the name takes in the text that follows. An edit there asks for a decision again; a name
 * made from less would give a new credential the decision made about the old one.
 */
interface Held {
  readonly named: string;
  readonly bare: string;
  readonly address?: string;
  readonly more?: boolean;
  readonly hollow?: boolean;
}
/* The text at a match, and, for one found inside base64, the file from the encoded run on. */
type Read = (text: string, beyond: string) => readonly Held[];

/*
 * A URL to the end of its host: `https://u:p@ss@host:80/x` gives `https://u:p@ss@host:80`, and a quote ends it too.
 * https://regex101.com/?flavor=javascript&regex=%5E%5B%5E%5Cs%40%5D*%40%5B%5E%5Cs%22%27%60%3C%3E%2F%5D*&testString=https%3A%2F%2Fu%3Ap%40ss%40host%3A80%2Fx
 */
const AUTHORITY = /^[^\s@]*@[^\s"'`<>/]*/;
/*
 * Of that, all to the last @ and the host's name without its port: "https://u:p@ss@host:80" gives "https://u:p@ss@host".
 * https://regex101.com/?flavor=javascript&regex=%5E.*%40%28%3F%3A%5C%5B%5B0-9A-Fa-f%3A.%5D*%5C%5D%7C%5BA-Za-z0-9._-%5D*%29&testString=https%3A%2F%2Fu%3Ap%40ss%40host%3A80
 */
const TO_HOST = /^.*@(?:\[[0-9A-Fa-f:.]*\]|[A-Za-z0-9._-]*)/;
/* Its password: "https://u:p@host" gives "p". https://regex101.com/?flavor=javascript&regex=%5E%5B%5E%3A%5D%2B%3A%5C%2F%5C%2F%5B%5E%3A%5D*%3A%28%5B%5E%40%5D*%29%40&testString=https%3A%2F%2Fu%3Ap%40host */
const PASSWORD = /^[^:]+:\/\/[^:]*:([^@]*)@/;
function ofUrl(text: string): Held {
  const [authority = text] = AUTHORITY.exec(text) ?? [];
  const [named = authority] = TO_HOST.exec(authority) ?? [];
  const [, bare = named] = PASSWORD.exec(authority) ?? [];
  return { named, bare, address: `${named}/` };
}
/* What stands to the next space: `a,b c` gives `a,b`. https://regex101.com/?flavor=javascript&regex=%5E%5CS*&testString=a%2Cb%20c */
const UNSPACED = /^\S*/;
/* What stands before a URL inside such a text, the quote of `x","b":"https://…`; the letters of `git+https://…` do not. https://regex101.com/?flavor=javascript&regex=%5B%5E%5CsA-Za-z0-9%2B.-%5D%28%3F%3D%5BA-Za-z%5D%5BA-Za-z0-9%2B.-%5D*%3A%5C%2F%5C%2F%29&testString=%22b%22%3A%22https%3A%2F%2Fh */
const BEFORE_URL = /[^\sA-Za-z0-9+.-](?=[A-Za-z][A-Za-z0-9+.-]*:\/\/)/g;
const WEB_URL = 'authenticated-url';
/* Every URL with a password in a text with no space: the detector's one match takes them all for one. */
const ofUrls: Read = text => {
  const [unspaced = ''] = UNSPACED.exec(text) ?? [];
  const apart = unspaced.replace(BEFORE_URL, ' ');
  if (apart === unspaced) return [ofUrl(unspaced)];
  const { candidates, truncated } = detectInText({ text: apart, decode: false });
  const urls = candidates.filter(({ rule }) => rule === WEB_URL);
  const more = truncated || urls.some(url => url.truncated);
  if (!urls.length) return [{ ...ofUrl(unspaced), more }];
  return urls.flatMap(({ occurrences }) => occurrences.map(({ column }) => ({ ...ofUrl(apart.slice(column - 1)), more })));
};
/*
 * A named variable and its value, to its closing quote or, with none, to the next space, without the punctuation there:
 * `NPM_TOKEN = "a:b"` gives NPM_TOKEN and a:b, as `NPM_TOKEN=a:b;` does.
 * https://regex101.com/?flavor=javascript&regex=%5E%28%5Cw%2B%29%5Cs*%5B%3A%3D%5D%5Cs*%28%3F%3AJSON%5C.stringify%5C%28%5Cs*%29%3F%28%3F%3A%22%28%28%3F%3A%5B%5E%22%5C%5C%5D%7C%5C%5C.%29*%29%7C%27%28%28%3F%3A%5B%5E%27%5C%5C%5D%7C%5C%5C.%29*%29%7C%28%5CS*%29%29&testString=NPM_TOKEN%20%3D%20%22a%3Ab%22
 */
const VARIABLE = /^(\w+)\s*[:=]\s*(?:JSON\.stringify\(\s*)?(?:"((?:[^"\\]|\\.)*)|'((?:[^'\\]|\\.)*)|(\S*))/i;
/* A text without the punctuation it ends with: `abc",` gives `abc`. From its end, once: an expression would begin again at each sign of a line of a hundred thousand brackets. */
const CLOSING: ReadonlySet<string> = new Set('"\',;)]}');
const unclosed = (text: string): string => {
  let end = text.length;
  while (CLOSING.has(text.charAt(end - 1))) end -= 1;
  return text.slice(0, end);
};
const ofVariable = (text: string): Held => {
  const [, name = '', double, single, unquoted = text] = VARIABLE.exec(text) ?? [];
  const bare = double ?? single ?? unclosed(unquoted);
  return { named: `${name}=${bare}`, bare };
};
/* A Docker login, base64 of "user:password", to its closing quote: `Ym90OnB3"` gives `Ym90OnB3`. https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z0-9%2B%2F%3D%5D*&testString=Ym90OnB3%22 */
const LOGIN = /^[A-Za-z0-9+/=]*/;
const ofLogin = (text: string): Held => {
  const [named = ''] = LOGIN.exec(text) ?? [];
  const login = Buffer.from(named, 'base64').toString('utf8');
  return { named, bare: login.slice(login.indexOf(':') + 1) };
};

/* The detectors that match a key's header. */
const HEADERS: ReadonlySet<string> = new Set(['private-key', 'pgp-private-key', 'dsa-private-key', 'encrypted-private-key', 'putty-private-key']);
/* How much of the file after a header is read for its key: an RSA key of 16,384 bits is about 13 KB. */
const KEY_LINES = 1000;
const KEY_TEXT = 32_768;
/* Where a key ends: "-----END RSA PRIVATE KEY-----", or PuTTY's "Private-MAC: 0a1b". https://regex101.com/?flavor=javascript&regex=-----END%7CPrivate-MAC&testString=-----END%20PRIVATE%20KEY----- */
const KEY_END = /-----END|Private-MAC/;
/* A line end written out, as JSON has it: "\n", "\r". https://regex101.com/?flavor=javascript&regex=%5C%5C%5Bnrt%5D&testString=%5Cn */
const WRITTEN_BREAK = /\\[nrt]/g;
/* What is not the key's own base64: spaces, quotes, dashes. https://regex101.com/?flavor=javascript&regex=%5B%5EA-Za-z0-9%2B%2F%3D%5D%2B&testString=MII%20E */
const NOT_KEY = /[^A-Za-z0-9+/=]+/g;
const lettersOf = (text: string): string => text.replace(WRITTEN_BREAK, '').replace(NOT_KEY, '');
/* Where a header's own text is over: the next one, or an end. https://regex101.com/?flavor=javascript&regex=-----%28%3F%3ABEGIN%7CEND%29%7CPrivate-MAC&testString=-----BEGIN%20CERTIFICATE----- */
const NEXT_MARK = /-----(?:BEGIN|END)|Private-MAC/;
/* A line of a key: the shortest key there is, PuTTY's of an Ed25519 one, is a single line of 48 letters. https://regex101.com/?flavor=javascript&regex=%5BA-Za-z0-9%2B%2F%5D%7B48%2C%7D&testString=AAAAIGh5cGhlbnMgYXJlIG5vdCBpbiBhIGtleSBsaW5lIGF0 */
const KEY_LINE = /[A-Za-z0-9+/]{48,}/g;
/* How far from the header its first line may stand: what an encrypted PEM or a PGP key says of itself comes before. */
const KEY_STARTS = 1024;
/* A digit or a plus, as "MC4CAQAw" has and "MCQCAQAw" has not. https://regex101.com/?flavor=javascript&regex=%5B%5Cd%2B%5D&testString=MC4CAQAw */
const NUMBERED = /[\d+]/;
/* Random letters have both cases and a digit among them; a long path or a word of the code beside a bare header has not. */
const holdsKey = (text: string): boolean => (text.slice(0, KEY_STARTS).match(KEY_LINE) ?? [])
  .some(line => line !== line.toLowerCase() && line !== line.toUpperCase() && NUMBERED.test(line));
/* A key's header and all that follows it to its end; with no end in reach, all that is in reach. It is hollow where no key follows it: neither in its text nor, where that was read from one piece of base64, in the pieces after. */
const ofKey: Read = (text, beyond) => {
  const near = text.slice(0, KEY_TEXT);
  const end = KEY_END.exec(near);
  const body = lettersOf(near.slice(0, end?.index).split('Private-Lines:').at(-1) ?? '');
  const named = `${body}\n${end ? '' : lettersOf(beyond.slice(0, KEY_TEXT))}`;
  /* Without its first dash the header is no mark itself. */
  const [own = ''] = (near.slice(1).split('Private-Lines:').at(-1) ?? '').split(NEXT_MARK);
  const pieces = end ? '' : beyond.slice(WRAPPED_RUN.exec(beyond)?.[0].length ?? 0);
  return [{ named, bare: named, hollow: !holdsKey(own) && !holdsKey(pieces) }];
};
const READ: ReadonlyMap<string, Read> = new Map<string, Read>([
  [WEB_URL, ofUrls], ['database-url-password', text => [ofUrl(text)]], ['contextual-provider-secret', text => [ofVariable(text)]],
  ['docker-config-auth', text => [ofLogin(text)]], ...[...HEADERS].map(rule => [rule, ofKey] as const)
]);

/*
 * A base64 run at the start of a text, with the line ends it was wrapped at, real or written out: "TUlJ\n  RQ== # key"
 * gives "TUlJ\n  RQ==".
 * https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z0-9%2B%2F%5D%2B%28%3F%3A%28%3F%3A%5Cs%7C%5C%5C%5Bnrt%5D%29%2B%5BA-Za-z0-9%2B%2F%5D%2B%29*%3D%7B0%2C2%7D&testString=TUlJ%5CnRQ%3D%3D%20%23%20key
 */
const WRAPPED_RUN = /^[A-Za-z0-9+/]+(?:(?:\s|\\[nrt])+[A-Za-z0-9+/]+)*={0,2}/;
/* The texts a place holds, each from the match on: the file's own, or, where a base64 run stands, what it decodes to, once for each time the match is in it. */
interface Place {
  readonly texts: readonly string[];
  readonly beyond: string;
  readonly encoded: boolean;
}
function placeOf({ rule, secret }: DetectedCandidate, { line, column }: Location, lines: readonly string[]): Place {
  const rest = (lines[line - 1] ?? '').slice(column - 1);
  const written = rest.startsWith(secret);
  if (written && !HEADERS.has(rule)) return { texts: [rest], beyond: '', encoded: false };
  const here = lines.slice(line - 1, line + KEY_LINES).join('\n').slice(column - 1);
  if (written) return { texts: [here], beyond: '', encoded: false };
  const decoded = Buffer.from((WRAPPED_RUN.exec(here)?.[0] ?? '').replace(WRITTEN_BREAK, ''), 'base64').toString('utf8');
  const texts = decoded.split(secret).slice(1).map(after => secret + after);
  return { texts: texts.length ? texts : [secret], beyond: here, encoded: true };
}

/* One credential of one file. */
interface Credential extends DetectedCandidate, Held {}
/* What one match comes to: itself, or, where its credential has to be read, one for each place and each credential there. */
function readOf(candidate: DetectedCandidate, lines: readonly string[]): Credential[] {
  const { rule, secret, occurrences, truncated } = candidate;
  const read = READ.get(rule);
  if (!read) return [{ ...candidate, named: secret, bare: secret }];
  const places = occurrences.filter((place, at) => occurrences.findIndex(other => other.line === place.line && other.column === place.column) === at);
  const found = places.flatMap(place => {
    const { texts, beyond, encoded } = placeOf(candidate, place, lines);
    const crowded = texts.length > MAX_OCCURRENCES_PER_CANDIDATE;
    return texts.slice(0, MAX_OCCURRENCES_PER_CANDIDATE).flatMap(text => read(text, beyond)).map(held => ({
      ...candidate, ...held, more: crowded || held.more === true, occurrences: [place], occurrenceCount: 1, truncated: false, decodedFrom: encoded ? 'base64' : null
    }));
  });
  /* The same credential at every place: the detector's own count of them stands, past those it names too. */
  const [first] = found;
  const [whole] = read(secret, '');
  if (first && found.length === places.length && found.every(one => one.named === first.named && one.named === whole?.named)) {
    return [{ ...first, occurrences, occurrenceCount: candidate.occurrenceCount, truncated, decodedFrom: candidate.decodedFrom ?? null }];
  }
  /* A place past those the detector names may hold another. */
  return found.map(one => ({ ...one, more: one.more || truncated }));
}
/* The credentials the detectors' matches come to: one a credential, with all its places, and named by the closer of two detectors. */
function credentialsOf(candidates: readonly DetectedCandidate[], lines: readonly string[]): Credential[] {
  const all = candidates.flatMap(candidate => readOf(candidate, lines));
  /* The closer of two knows the credential alone, at every place the other does: at one more, a waiver there would hide this. */
  const closer = (one: Credential): boolean => READ.has(one.rule) && all.some(other => other.rule !== one.rule && other.secret === one.bare
    && other.occurrenceCount >= one.occurrenceCount && one.occurrences.every(({ line }) => other.occurrences.some(place => place.line === line)));
  return [...all.filter(one => !closer(one)).reduce((kept: Map<string, Credential>, one) => {
    const key = `${one.rule}\n${one.named}`;
    const same = kept.get(key);
    return kept.set(key, same ? {
      ...same, occurrences: [...same.occurrences, ...one.occurrences], occurrenceCount: same.occurrenceCount + one.occurrenceCount, more: same.more === true || one.more === true,
      truncated: same.truncated || one.truncated, decodedFrom: same.decodedFrom && one.decodedFrom ? same.decodedFrom : null
    } : one);
  }, new Map()).values()];
}

/*
 * Made-up credentials are common in test files, and so are real ones. What is listed from there is what tells of itself: a
 * value in the form its issuer gives real ones that is no known placeholder, or a whole private key, whose random letters
 * are not asked for a placeholder's words, for one key in a thousand has them by chance. The rest is counted: a public key
 * or one of a test mode (the engine calls it a warning, or it says so itself), an address of the machine itself, a header
 * with no key after it, and what has no issuer's form, a password in a URL, a named variable or a Docker login.
 */
const telling = ({ rule, bare, hollow }: Credential, hit: SecretHit | undefined): boolean => hit !== undefined && hit.severity !== 'warning'
  && (HEADERS.has(rule) ? !hollow : !READ.has(rule) && !SANDBOXED.some(prefix => bare.startsWith(prefix)) && plausibleSecret(bare));
/* The test modes whose keys the engine's own rule takes with the real ones. */
const SANDBOXED = Object.freeze(['shippo_test_', 'access-sandbox-', 'FLWSECK_TEST-']);
const IN_TEST = Object.freeze({
  verdict: 'needs-validation', evidence: 'pattern',
  blocker: 'It is in a test file, where made-up credentials are common. It has the form its issuer gives real ones and is no known placeholder, so the text alone cannot say which it is. Its severity is held at serious until someone has looked.',
  check: 'Find where the value came from. If its issuer ever gave it out, replace it: a test file is as readable as any other. If it was made up for the test, mark this a false positive, or waive the line with a reason.'
});

/* Lines end as the detectors count them (exposure-detection.ts createLocator): "a\r\nb\rc" is three. https://regex101.com/?flavor=javascript&regex=%5Cr%5Cn%7C%5Cr%7C%5Cn&testString=a */
const LINE_END = /\r\n|\r|\n/;

export interface ExposurePass {
  /* The reader, watched: every text it gives the engine is searched on the way. */
  readonly watch: (reader: AuditReader) => AuditReader;
  /* The engine's findings, with this pass's in place of the engine's own for the files it searched. */
  readonly merge: (findings: readonly unknown[]) => unknown[];
  /* The coverage, with what the pass counted; what it could not search leaves the scan incomplete. */
  readonly account: <C extends { readonly complete: boolean; readonly limits: readonly string[] }>(coverage: C) => C & { readonly secrets: SecretCoverage };
}
export interface ExposurePassInput {
  readonly lent: ExposureKey;
  readonly share: Share;
  /* The engine's own limits for this scan: the pass searches the files they select, and no other of the same content. */
  readonly limits: AuditLimits;
  /* Whether the scan's reading time is over: past it no key file is asked for. */
  readonly late: () => boolean;
}

/* One scan's pass. */
export function exposurePass({ lent, share, limits, late }: ExposurePassInput): ExposurePass {
  const pathsOf = new Map<string, string[]>();
  const searched = new Set<string>();
  const cut = new Set<string>();
  /* Files whose credentials there was no room for: the engine's own findings stand for them. */
  const refused = new Set<string>();
  /* The stores of keys this pass named: an engine that names them too says the same thing twice. */
  const stores = new Set<string>();
  const found = new Map<string, Record<string, unknown>>();
  const counts = { waived: 0, inTestPaths: 0, keyFiles: 0, keyFilesNotRead: 0 };

  const finding = (path: string, named: string, { rule, severity, detail }: SecretHit, line: number | null, secret: SecretMark, said: Readonly<Record<string, unknown>> = {}): Record<string, unknown> => {
    const print = fingerprintFor({
      hmacKey: lent.key, keyVersion: FINGERPRINT_VERSION, rulesVersion: FINGERPRINT_VERSION, engineVersion: FINGERPRINT_VERSION, path, rule: secret.rule, secret: named
    });
    return { ...describe(rule, path, line, severity, detail), ...assurance({ rule, path, line, severity, detail }), ...said, id: `${KEYED_ID}${print}`, secret };
  };
  /* One file's findings, all of them or none. */
  const record = (path: string, findings: readonly Record<string, unknown>[]): void => {
    if (found.size + findings.length > MAX_CREDENTIALS) { cut.add(path); refused.add(path); return; }
    findings.forEach(one => found.set(String(one.id), one));
  };

  /* One credential of one file: its places, less those the source waives and those that are no exposure. */
  const keep = (path: string, isWaived: (line: number) => boolean, credential: Credential): Record<string, unknown>[] => {
    const { rule, named, occurrences, occurrenceCount, truncated, decodedFrom } = credential;
    const tested = isTestPath(path);
    const hits = hitsOf(credential, credential.address);
    if (tested && !telling(credential, hits[0])) { counts.inTestPaths += 1; return []; }
    const standing = hits.filter(hit => !isWaived(hit.line));
    const [first] = standing;
    if (!first) {
      if (hits.length) counts.waived += 1;
      /* The detectors name a credential's first twenty places: a waiver at each of those says nothing of the next. */
      if (hits.length && truncated) cut.add(path);
      return [];
    }
    const at = [...new Set(standing.map(hit => hit.line))].sort((a, b) => a - b);
    const without = occurrences.length - standing.length;
    return [finding(path, named, tested ? { ...first, severity: 'serious' } : first, at[0] ?? null, {
      /* Past the places named, a count is only of matches: where some place does not stand, those are not counted. */
      rule, count: truncated && without ? standing.length : occurrenceCount - without, lines: at,
      ...(truncated ? { truncated } : {}), ...(decodedFrom ? { encoding: decodedFrom } : {})
    }, tested ? IN_TEST : {})];
  };

  /* One released text. It yields to the event loop when done, so the lease's renewals keep their time. */
  const search = async (path: string, text: string): Promise<void> => {
    if (searched.has(path)) return;
    searched.add(path);
    const { candidates, truncated } = detect(text);
    const lines = candidates.length ? text.split(LINE_END) : [];
    const credentials = credentialsOf(candidates, lines);
    if (truncated || credentials.some(({ more }) => more)) cut.add(path);
    /* Each line is read for a waiver once, however many credentials stand on it. */
    const waived = new Map<number, boolean>();
    const isWaived = (line: number): boolean => {
      const known = waived.get(line) ?? Boolean(suppression(lines, line, SECRET_RULE));
      waived.set(line, known);
      return known;
    };
    record(path, credentials.flatMap(credential => keep(path, isWaived, credential)));
    await breathe();
  };
  const searchAll = (texts: readonly (readonly [string, unknown])[]): Promise<void> => texts.reduce(async (before: Promise<void>, [path, text]) => {
    await before;
    if (typeof text === 'string') await search(path, text);
  }, Promise.resolve());

  /* A store of keys by its name and its blob: another blob is another finding. */
  const name = ({ path, sha }: Entry): void => detectInPath({ path, sha }).candidates.forEach(candidate => {
    stores.add(path);
    if (isTestPath(path)) { counts.inTestPaths += 1; return; }
    const [hit] = hitsOf(candidate);
    if (hit) record(path, [finding(path, candidate.secret, hit, null, { rule: candidate.rule, count: 1, lines: [] }, NOT_OPENED)]);
  });

  /* The key files, first: the share of the budget is theirs, and nothing the engine reads is later for it. The product's come before those of its tests. */
  const keyFiles = async (entries: readonly Entry[], read: (paths: string[]) => Promise<ReadonlyMap<string, { readonly text?: unknown }>>): Promise<void> => {
    const wanted = entries.filter(holdsKeys).sort((a, b) => Number(isTestPath(a.path)) - Number(isTestPath(b.path)) || byPath(a, b));
    const paths = late() ? [] : within(wanted.filter(readable), share);
    const texts = paths.length ? await read(paths) : new Map<string, { readonly text?: unknown }>();
    await searchAll([...texts].map(([path, blob]) => [path, blob.text] as const));
    counts.keyFiles = texts.size;
    counts.keyFilesNotRead = wanted.length - texts.size;
  };

  return {
    watch: reader => {
      const { readBlobTexts } = reader;
      return {
        ...reader,
        async readTree(input) {
          const tree = await reader.readTree(input);
          selectFiles(tree.entries, limits, tree.skipped).selected.map(entryOf).forEach(({ path, sha }) => pathsOf.set(sha, [...(pathsOf.get(sha) ?? []), path]));
          const entries = tree.entries.map(entryOf).filter(own);
          entries.forEach(name);
          await keyFiles(entries, async paths => (readBlobTexts ? readBlobTexts({ ...input, paths }) : new Map()));
          return tree;
        },
        async readBlob(input) {
          const blob = await reader.readBlob(input);
          await searchAll((pathsOf.get(String(input.sha)) ?? []).map(path => [path, blob.text] as const));
          return blob;
        },
        ...(readBlobTexts && {
          async readBlobTexts(input) {
            const texts = await readBlobTexts(input);
            await searchAll([...texts].map(([path, blob]) => [path, blob.text] as const));
            return texts;
          }
        })
      };
    },
    merge: findings => {
      const answered = (path: string): boolean => (searched.has(path) || stores.has(path)) && !refused.has(path);
      return [...findings.filter(one => !(isObject(one) && one.rule === SECRET_RULE && answered(String(one.path)))), ...found.values()];
    },
    account: coverage => {
      const stopped = [...(cut.size ? [SECRET_LIMITS.truncated] : []), ...(counts.keyFilesNotRead ? [SECRET_LIMITS.notRead] : [])];
      const setAside = counts.waived + counts.inTestPaths ? [SECRET_LIMITS.notListed] : [];
      return {
        ...coverage, complete: coverage.complete && !stopped.length, limits: [...coverage.limits, ...stopped, ...setAside],
        secrets: { scheme: schemeOf(lent), read: searched.size, truncated: cut.size, ...counts }
      };
    }
  };
}
