/*
 * Manifests that may be slow to read, tried before the thread that serves reads them.
 *
 * The pinned engine reads a manifest that is no lockfile with expressions over its whole text. The time of some grows with
 * the cube of the blanks in a row ("<version>" and 4,096 spaces took more than six seconds), of others with the square of
 * the length (a quarter of a megabyte of "<!--" did), and four properties of a pom.xml that name one another write a text
 * of any length. The inventory is read on the caller's own thread: the scan worker's, which renews its lease and serves
 * every workspace, or the server's. So a manifest with a sign of it is read on the analysis thread first, by itself, for a
 * time that is given. One that does not come back is held back: its text is not handed on, the reading goes on without it,
 * and it is counted as unread, so the inventory is not whole. The signs are wide, since trying one that is well costs what
 * reading it does; what has none of them was measured to take under 0.1 s.
 */
import { read } from '../../../platform/values/fields.ts';
import { BUDGET, analyseOffThread, type OffThreadOptions } from './audit-worker.ts';
import type { AuditReader } from './audit-repository.ts';
import { assertAuditActive } from '../domain/audit-cancellation.ts';
import { isDockerfile } from '../domain/audit-files.ts';
import { manifestParserFor } from '../domain/ecosystems.ts';

/* The reason a scan's coverage counts them under, as "skipped_slow_to_read". */
export const SLOW_SKIP = 'slow_to_read';
export interface TrialLimits {
  /* How long the manifests that are tried together may take, with the start of the thread. */
  readonly onceMs: number;
  /* How long all of one reading's trials may: past it, a manifest with a sign is held back untried. */
  readonly allMs: number;
  /* The most that are tried together. If they do not come back, each is tried by itself. */
  readonly atOnce: number;
}
export const TRIAL: TrialLimits = Object.freeze({ onceMs: 5_000, allMs: 30_000, atOnce: 8 });

const LONG_TEXT = 16_384;
/* Sixty-four blanks in a row, line ends among them: "<version>" and a line of spaces; not an indented line of a manifest. https://regex101.com/?flavor=javascript&regex=%5Cs%7B64%7D&testString=%20%20%3Cversion%3E1.0%3C%2Fversion%3E */
const LONG_BLANK = /\s{64}/;
/* Whether an element of a pom.xml names two properties, as "<a>${b}${b}</a>": what it stands for may be longer than what it says. */
const isGrowing = (text: string): boolean => text.split('<').some(part => part.indexOf('${') !== part.lastIndexOf('${'));
/* What the engine reads a path as, by its name: the reader of its kind; null for what is not tried. */
const kindOf = (path: string): unknown => manifestParserFor(path) ?? (isDockerfile(path) ? 'Dockerfile' : null);
interface Manifest { readonly path: string; readonly text: string }
export const mayBeSlow = ({ path, text }: Manifest): boolean => kindOf(path) !== null && (text.length > LONG_TEXT || LONG_BLANK.test(text) || (path.endsWith('pom.xml') && isGrowing(text)));

interface Waiting {
  readonly files: readonly Manifest[];
  readonly say: (isRead: boolean) => void;
  readonly fail: (error: unknown) => void;
}
export interface TriedReader {
  readonly reader: AuditReader;
  /* How many files were held back so far. */
  readonly held: { readonly count: number };
}
type TrialOptions = Pick<OffThreadOptions, 'signal' | 'spawn' | 'budget'> & { readonly limits?: TrialLimits; readonly now?: () => number };

/* A reader that hands on no manifest whose reading does not end. What it was asked for, and what else it answers, stay as they were. */
export function triedFirst(reader: AuditReader, { signal, spawn, budget = BUDGET, limits = TRIAL, now = Date.now }: TrialOptions = {}): TriedReader {
  const held = { count: 0 };
  /* The paths of each text, one of each kind: the same bytes may be a pom.xml and a Gemfile. */
  const pathsOf = new Map<string, Map<unknown, string>>();
  const known = new Map<string, Promise<boolean>>();
  const waiting: Waiting[] = [];
  let [left, isTrying] = [limits.allMs, false];

  /*
   * Whether the thread reads these and comes back in time. An error of the thread, memory among them, says no as well. The
   * time counts from when the thread is ours: another audit may hold it before. A server with no place left for one that
   * waits refuses the audit, as it refuses its analysis.
   */
  async function comesBack(files: readonly Manifest[]): Promise<boolean> {
    const clock = { from: now() };
    try {
      await analyseOffThread({ files, paths: files.map(({ path }) => path) }, {
        signal, ...(spawn && { spawn }), budget: { ...budget, traceMs: 0, hardMs: Math.min(limits.onceMs, left), fallbackMs: 1 }, onStage: stage => { if (stage === 'analysing') clock.from = now(); }
      });
      return true;
    } catch (error) {
      assertAuditActive(signal);
      if (read(error, 'code') === 'AUDIT_BUSY') throw error;
      return false;
    } finally {
      left -= now() - clock.from;
    }
  }
  async function settle(batch: readonly Waiting[]): Promise<void> {
    const isRead = left > 0 && await comesBack(batch.flatMap(({ files }) => files));
    if (isRead || batch.length === 1) batch.forEach(({ say }) => { say(isRead); });
    else for (const one of batch) await settle([one]);
  }
  /* One trial at a time, of all that wait by then. */
  async function run(): Promise<void> {
    if (isTrying) return;
    isTrying = true;
    while (waiting.length) {
      const batch = waiting.splice(0, limits.atOnce);
      try { await settle(batch); } catch (error) { batch.forEach(({ fail }) => { fail(error); }); }
    }
    isTrying = false;
  }

  return {
    held,
    reader: {
      ...reader,
      async readTree(input) {
        const tree = await reader.readTree(input);
        tree.entries.forEach(({ path, sha }) => {
          const kind = kindOf(path);
          if (kind !== null) pathsOf.set(String(sha), (pathsOf.get(String(sha)) ?? new Map<unknown, string>()).set(kind, path));
        });
        return tree;
      },
      async readBlob(input) {
        const blob = await reader.readBlob(input);
        const { text } = blob;
        const sha = String(input.sha);
        const files = typeof text === 'string' ? [...pathsOf.get(sha)?.values() ?? []].map(path => ({ path, text })) : [];
        if (!files.some(mayBeSlow)) return blob;
        /* One text under many paths is tried once. */
        const isRead = known.get(sha) ?? new Promise<boolean>((say, fail) => { waiting.push({ files, say, fail }); });
        known.set(sha, isRead);
        void run();
        if (await isRead) return blob;
        held.count += 1;
        return {};
      }
    }
  };
}
