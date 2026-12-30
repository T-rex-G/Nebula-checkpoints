/*
 * The trace of a repository's programs, those of JavaScript and TypeScript put into the one form that the tracers follow
 * first (uranus-ts-plain.ts). The compiler that this needs is loaded only where a file answers requests, and reads only
 * such files and what they take from the repository's others.
 */
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { analyseFlows as follow, type FlowFile, type FlowOptions, type FlowReading, type TracedFlowRecord } from './uranus-flow.ts';
import { OURS, SITE } from './uranus-ts-candidates.ts';
import type * as Plain from './uranus-ts-plain.ts';
import type { Origin } from './uranus-ts-text.ts';

const PROGRAM = /\.(?:[cm]?[jt]s|[jt]sx)$/;
const LEFT_OUT = /\.min\.js$|\.d\.[cm]?ts$/;
/* A file that answers requests names one: `req`, `ctx`, its parts by their names, `({ query }, res)`, or by a decorator, `@Query("name")`. One that takes in a framework or a store says what the others work with. */
const ANSWERS = /\b(?:req|request|ctx|res|response|reply|ValidationPipe)\b|@(?:Query|Param|Body|Headers|UploadedFiles?)\s*\(|['"](?:fastify|hono|mongodb|mongoose)['"]/;
/* The last part of each relative path that a file takes something from, without its ending: `store` of `"../data/store.js"`. */
const TAKEN = /['"]\.{1,2}\/(?:[^'"\n]*\/)?([^'"/\n]+?)(?:\.[cm]?[jt]sx?)?['"]/g;
const LARGEST = 128 * 1024;

let plain: typeof Plain.plainPrograms | undefined;
/* Our own sibling, natively or compiled; no name comes from the audited tree. */
function loadPlain(): typeof Plain.plainPrograms {
  if (plain) return plain;
  const native = fileURLToPath(import.meta.resolve('./uranus-ts-plain.ts'));
  const implementation: typeof Plain = createRequire(import.meta.url)(import.meta.url.endsWith('.ts') ? native : native.replace(/\.ts$/, '.js'));
  plain = implementation.plainPrograms;
  return plain;
}

const textIn = (file: FlowFile): string | null => (typeof file.text === 'string' && PROGRAM.test(file.path) && !LEFT_OUT.test(file.path) ? file.text : null);
/* The files that a request reaches: those that name one, and whatever has a name that these take something from. And those besides that take something from one of them. */
function reached(all: readonly Plain.PlainFile[]): { readonly programs: Plain.PlainFile[]; readonly besides: Plain.PlainFile[] } {
  const named = new Map<string, Plain.PlainFile[]>();
  const programs = all.filter(({ text }) => text.length <= LARGEST);
  programs.forEach(file => {
    const [base = '', directory = ''] = file.path.split('/').reverse();
    const name = base.replace(PROGRAM, '');
    [name, ...name === 'index' ? [directory] : []].forEach(one => { named.set(one, [...named.get(one) ?? [], file]); });
  });
  const found = new Set(programs.filter(({ text }) => ANSWERS.test(text)));
  const takenBy = ({ text }: Plain.PlainFile): readonly Plain.PlainFile[] => [...text.matchAll(TAKEN)].flatMap(([, name = '']) => named.get(name) ?? []);
  /* A set gives what is added to it while it is read. */
  for (const one of found) takenBy(one).forEach(file => { found.add(file); });
  return { programs: [...found], besides: found.size ? all.filter(one => !found.has(one) && takenBy(one).some(file => found.has(file))) : [] };
}

/* How often what is read of a request may be handed on before a trace begins. */
const HANDED_ON = 4;
/* A trace that begins where the caller's value is read in the file itself, and then says how it came to where the tracer found it. */
function begun(flow: TracedFlowRecord, origins: ReadonlyMap<string, Origin>): TracedFlowRecord {
  const [first, ...rest] = flow.trace;
  if (first?.role !== 'entrypoint') return flow;
  const taken = [first];
  let { path, line } = first;
  for (let origin = origins.get(`${path}:${line}`); origin && taken.length <= HANDED_ON; origin = origins.get(`${path}:${line}`)) {
    if (origin.from.path === path && origin.from.line === line) break;
    ({ path, line } = origin.from);
    taken.splice(0, 1, { ...first, path, line }, { path: origin.path, line: origin.line, role: 'propagation', note: origin.note });
  }
  return taken.length === 1 ? flow : { ...flow, trace: [...taken, ...rest] };
}

/* A part of the trace's own time: what is not put into that form by then is traced as it is. */
const SHARE = 0.25;

/* The programs that were put into that form, each by its path, with what the tracers are to know of it. */
export type PlainForm = Plain.PlainPrograms;
export function plainOf(files: readonly FlowFile[], until: number, now: () => number = Date.now): PlainForm | null {
  const { programs, besides } = reached(files.flatMap(file => { const text = textIn(file); return text === null ? [] : [{ path: file.path, text }]; }));
  if (!programs.length) return null;
  const given = new Map(programs.map(({ path, text }) => [path, text]));
  const form = loadPlain()(programs, besides, () => now() > until);
  return { ...form, texts: new Map([...form.texts].filter(([path, text]) => given.get(path) !== text)) };
}
/* `asWritten`: how many programs were traced as they are, for want of room or time to put them into that form. */
export type TraceReading = FlowReading & { readonly asWritten?: number };

/* `plain`: the form, where another thread has made it (application/audit-worker.ts), and null where that made none. */
export function analyseFlows(files: readonly FlowFile[], { plain: made, ...options }: FlowOptions & { readonly plain?: PlainForm | null } = {}): TraceReading {
  const now = options.now ?? Date.now;
  const started = now();
  const until = options.deadline !== undefined && Number.isFinite(options.deadline) ? started + Math.max(0, options.deadline - started) * SHARE : Infinity;
  const form = made === undefined ? plainOf(files, until, now) : made;
  if (!form) return follow(files, options);
  const { texts, decided, marks, origins, left, limit } = form;
  /* A file that writes our own sign itself is not taken at its word. */
  const isDecided = ({ path, text }: FlowFile): boolean => decided.has(path) && typeof text === 'string' && !text.includes(OURS) && !text.includes(SITE);
  const reading = follow(files.map(file => ({ ...file, text: texts.get(file.path) ?? file.text, isDecided: isDecided(file) })), options);
  const from = new Map(origins.map(origin => [`${origin.path}:${origin.line}`, origin]));
  /* Where not every program was put into that form, less was followed than can be. */
  const stats = limit ? { ...reading.stats, limit: reading.stats.limit ?? limit } : reading.stats;
  return { ...reading, asWritten: left, stats, flows: reading.flows.map(flow => begun(flow, from)), settled: [...reading.settled, ...marks] };
}
