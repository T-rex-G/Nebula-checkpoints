/*
 * The programs of a repository in the one form that the tracers follow: a request's fields read where they are used, small
 * functions of its own written out, and a value that a test has settled as the constant it is then worth. For the trace
 * alone: the rules read each file as it is, nothing of this text leaves, and every line keeps its number. Where something of a
 * request is then read in another line than before, `origins` says where it was, so that a trace begins there.
 */
import type ts from 'typescript';
import { takenApart } from './uranus-ts-apart.ts';
import { escapedRead } from './uranus-ts-escape.ts';
import { frameworkRead } from './uranus-ts-frameworks.ts';
import { writtenOut, type Known } from './uranus-ts-inline.ts';
import { Modules, fileFrom, moduleOf, reachesOf, type Module, type Outline } from './uranus-ts-modules.ts';
import { receiversNamed } from './uranus-ts-receivers.ts';
import { requestRead } from './uranus-ts-request.ts';
import { schemasRead } from './uranus-ts-schemas.ts';
import { isOurs, settledIn, type Mark } from './uranus-ts-settle.ts';
import { shortened } from './uranus-ts-shorten.ts';
import { leftIn, stateRead } from './uranus-ts-state.ts';
import { parsed, type Origin } from './uranus-ts-text.ts';

export interface PlainFile { readonly path: string; readonly text: string }
/* `decided`: the files in which it was asked of each test of a list what it proves, so that nothing is taken for a proof there which is not written as one. `left`: how many programs there was no room or time for: they are traced as they are, and the audit says so. `limit`: what ended the work, where it was not the most that is done. */
export interface PlainPrograms { readonly texts: ReadonlyMap<string, string>; readonly decided: ReadonlySet<string>; readonly marks: readonly Mark[]; readonly origins: readonly Origin[]; readonly left: number; readonly limit: 'time' | 'memory' | null }
type Change = (module: Module, modules: Modules) => string;

/* What a function gives may be taken apart again, or be the argument of another. */
const ROUNDS = [1, 2];
const LONGEST_TEXT = 400 * 1024;

/* The files as they stand, each read once for each text that it has had. */
class Programs {
  private readonly texts: Map<string, string>;
  private readonly others: readonly Outline[];
  private readonly isLate: () => boolean;
  private readonly read = new Map<string, { readonly text: string; readonly module: Module | null }>();
  /* What each file changes, as it said it at first; and what that does to the others. */
  private readonly changes: Map<string, Pick<Module, 'changed' | 'touches'>>;
  private reaches: ReturnType<typeof reachesOf> | null = null;
  private modules: Modules | null = null;
  constructor(files: readonly PlainFile[], outlines: readonly Outline[], isLate: () => boolean) {
    this.texts = new Map(files.map(({ path, text }) => [path, text]));
    this.others = outlines.filter(({ path }) => !this.texts.has(path));
    this.changes = new Map(outlines.filter(({ path }) => this.texts.has(path)).map(({ path, changed, touches }) => [path, { changed, touches }]));
    this.isLate = isLate;
  }

  private module(path: string, text: string): Module | null {
    const last = this.read.get(path);
    if (last?.text === text) return last.module;
    if (this.isLate()) return null;
    let module: Module | null = null;
    try {
      const source = parsed(path, text);
      module = source && moduleOf(path, source, this.changes.get(path));
      if (module) this.changes.set(path, { changed: module.changed, touches: module.touches });
    } catch { /* What cannot be read is traced as it is. */ }
    this.read.set(path, { text, module });
    return module;
  }

  /* A step over every file, or over `own`, and the files that it was made in. A file that a step cannot change stays as it was: it is traced all the same. */
  step(change: Change, own?: ReadonlySet<string>): ReadonlySet<string> {
    /* What the last step left as it was need not be put together again. */
    if (!this.modules) {
      const modules = [...this.texts].flatMap(([path, text]) => this.module(path, text) ?? []);
      this.reaches ??= reachesOf([...modules, ...this.others], new Map([...this.texts.keys()].map(path => [path, path])));
      this.modules = new Modules(modules, this.reaches, this.others);
    }
    const { modules } = this;
    const made = new Set<string>();
    const changed = [...this.texts].flatMap(([path, text]): [string, string][] => {
      const module = this.isLate() || own?.has(path) === false ? undefined : modules.get(path);
      if (!module) return [];
      try {
        const now = change(module, modules);
        /* The tracers leave out what is longer than this, and a form that is not read, or is no program, would hide what the file does. */
        const isChanged = now !== text;
        if (isChanged && (now.length > LONGEST_TEXT || !this.module(path, now))) return [];
        made.add(path);
        return isChanged ? [[path, now]] : [];
      } catch { return []; }
    });
    changed.forEach(([path, text]) => { this.texts.set(path, text); });
    if (changed.length) this.modules = null;
    return made;
  }

  get all(): ReadonlyMap<string, string> { return this.texts; }
}

/*
 * The most text that is gone through at once. The tree of a program takes up to ninety times its text, and the thread that
 * reads a repository has 224 MiB for all that it does. What is more is gone through in parts: each file with what it takes
 * from others and what those take. Of the rest of the program, what each file changes is known, and no tree is kept.
 */
const TOGETHER = 1024 * 1024;
/* The most of a repository that is, over all its parts: the same files each time, whatever else the server does, and about ten seconds. */
const MOST = 4 * TOGETHER;
const NEAR = [1, 2];
const sizeOf = (files: readonly PlainFile[]): number => files.reduce((sum, { text }) => sum + text.length, 0);

/* No file that is longer is read (uranus-trace.ts), or looked at. */
const LARGEST = 128 * 1024;
/* Each relative path that a text names: `./names` of `require("./names")`. */
const NAMED = /['"](\.{1,2}\/[^'"\n]+)['"]/g;
function outlineOf({ path, text }: PlainFile): Outline {
  try {
    const source = text.length > LARGEST ? null : parsed(path, text);
    if (source) {
      const { imports, changed, touches } = moduleOf(path, source);
      return { path, text, imports, changed, touches, left: leftIn(source).map(({ at }) => at) };
    }
  } catch { /* As one that cannot be read. */ }
  /* It may do anything with what it takes. */
  const elsewhere = [...text.matchAll(NAMED)].map(([, from = '']) => ({ from, name: '*', isGiven: false }));
  return { path, text, imports: new Map(), changed: new Set(), touches: { loose: new Set(), exported: new Set(), elsewhere }, left: [] };
}
/* A field of a request is taken: `ctx.params`, `{ body } = request`, `@Query("name")`, `({ query }, res) =>`. */
const READS = /\b(?:req|request|ctx|c)\s*(?:\.|\?\.|\[)\s*['"]?(?:query|body|params?|headers|cookies|files?|req|request)\b|\}\s*=\s*(?:await\s+)?(?:req|request|ctx)\b|@(?:Query|Param|Body|Headers|UploadedFiles?)\s*\(|\(\s*\{[^()]{0,200}\b(?:query|body|params|headers|cookies)\b/;
/* A function is given one: `(req, res) =>`, `async ctx =>`. */
const GIVEN = /\(\s*(?:req|request|ctx)\s*[,):]|\b(?:req|request|ctx)\s*=>/;
/* Something is done that a request may do harm in: a statement, a command, a file, an address, a page. */
const ACTS = /\b(?:exec\w*|spawn\w*|query|execute|raw|\$(?:query|execute)RawUnsafe|prepare|find\w*|update\w*|delete\w*|aggregate|count\w*|distinct|replaceOne|readFile\w*|create\w+Stream|writeFile\w*|appendFile\w*|unlink\w*|rm\w*|sendFile|download|redirect|fetch|axios|got|send|html|write|render|insertAdjacentHTML|eval|Function|runIn\w+)\s*[(`<.]|\binnerHTML\b/;
interface Part { readonly own: Set<string>; readonly files: Map<string, PlainFile> }
/*
 * The files that read a request and those that are given one, each in one part of its own with what it takes and what that
 * takes, and then those that act on something, with what they take. The others only hand values on: they are looked at where
 * those are, and stay as they are.
 */
function partsOf(files: readonly PlainFile[], outlines: readonly Outline[]): Part[] {
  const byPath = new Map(files.map(file => [file.path, file]));
  const takes = new Map(outlines.map(({ path, imports }) => [path, [...new Set([...imports.values()].flatMap(({ from }) => fileFrom(byPath, path, from) ?? []))]]));
  const kinds = files.map(file => ({ file, kind: [READS, GIVEN, ACTS].findIndex(said => said.test(file.text)) }));
  return [NEAR, NEAR, NEAR.slice(1)].flatMap((steps, kind) => {
    const own = kinds.flatMap(one => (one.kind === kind ? [one.file] : []));
    const parts: (Part & { size: number })[] = [];
    own.forEach(file => {
      const near = [...steps.reduce((found, _) => new Set([...found, ...[...found].flatMap(({ path }) => takes.get(path) ?? [])]), new Set([file]))];
      let part = parts.at(-1);
      if (!part || part.size + sizeOf(near.filter(({ path }) => !part?.files.has(path))) > TOGETHER) {
        part = { own: new Set(), files: new Map(), size: 0 };
        parts.push(part);
      }
      part.own.add(file.path);
      /* The nearest come first: where one file takes more than fits, the farther ones are left out. */
      for (const one of near) if (!part.files.has(one.path) && part.size + one.text.length <= TOGETHER) { part.files.set(one.path, one); part.size += one.text.length; }
    });
    return parts;
  });
}

type Form = Pick<PlainPrograms, 'texts' | 'decided' | 'marks' | 'origins'>;
/* `besides`: the files that take something from these and are not to be read themselves. */
export function plainPrograms(files: readonly PlainFile[], besides: readonly PlainFile[], isLate: () => boolean): PlainPrograms {
  const outlinesOf = (all: readonly PlainFile[]): Outline[] => all.flatMap(file => (isLate() ? [] : [outlineOf(file)]));
  const known = outlinesOf(besides);
  const isWhole = sizeOf(files) <= TOGETHER;
  const outlines = isWhole ? [] : outlinesOf(files);
  const read: { texts: Map<string, string>; decided: Set<string>; marks: Mark[]; origins: Origin[] } = { texts: new Map(files.map(({ path, text }) => [path, text])), decided: new Set(), marks: [], origins: [] };
  /* What is not gone through is known by its outline. Where not all were made in time, no value can be said to stay as it is. */
  if (isLate()) return { ...read, left: files.length, limit: 'time' };
  if (isWhole) {
    const form = goneThrough(files, new Set(files.map(({ path }) => path)), known, isLate);
    return isLate() ? { ...form, left: files.length, limit: 'time' } : { ...form, left: 0, limit: null };
  }
  let [gone, left] = [0, 0];
  partsOf(files, outlines).forEach(({ own, files: near }) => {
    gone += sizeOf([...near.values()]);
    if (gone > MOST || isLate()) { left += own.size; return; }
    const { texts, decided, marks, origins } = goneThrough([...near.values()], own, [...known, ...outlines], isLate);
    if (isLate()) left += own.size;
    const isOwn = ({ path }: { readonly path: string }): boolean => own.has(path);
    texts.forEach((text, path) => { if (own.has(path)) read.texts.set(path, text); });
    decided.forEach(path => { read.decided.add(path); });
    read.marks.push(...marks.filter(isOwn));
    read.origins.push(...origins.filter(isOwn));
  });
  return { ...read, left, limit: isLate() ? 'time' : null };
}

/* `own`: the files whose form is asked for; the others are there for what these take from them. */
function goneThrough(files: readonly PlainFile[], own: ReadonlySet<string>, outlines: readonly Outline[], isLate: () => boolean): Form {
  const [marks, origins]: [Mark[], Origin[]] = [[], []];
  const programs = new Programs(files, outlines, isLate);
  /* What is read so once stays so: a file is gone through again only where another step has changed it. */
  const isRead = new Map<string, string>();
  const read: Change = ({ path, source, declared }) => {
    if (isRead.get(path) === source.text) return source.text;
    const text = requestRead(source, declared);
    isRead.set(path, text);
    return text;
  };
  programs.step(frameworkRead);
  programs.step(read);
  programs.step(schemasRead);
  /* A page that a function makes can be written out only where nothing in it is another file's: `${escapeHtml(name)}` is a text by then. */
  programs.step(escapedRead);
  ROUNDS.forEach(round => {
    const known = new Map<ts.Node, Known | null>();
    programs.step((module, modules) => writtenOut(module, modules, known, round, origins, (name, at) => isOurs(name, at, modules)));
    programs.step(read);
  });
  /* What the others give is written out by now. */
  programs.step(receiversNamed, own);
  programs.step(escapedRead, own);
  const decided = programs.step((module, modules) => {
    const settled = settledIn(module, modules);
    marks.push(...settled.marks);
    return settled.text;
  }, own);
  programs.step((module, modules) => stateRead(module, modules, origins), own);
  programs.step(module => shortened(module, marks), own);
  programs.step(takenApart, own);
  return { texts: programs.all, decided, marks, origins };
}
