// Offline replay. The trusted engine and the bare input repository are separate arguments.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { git } = require('./uranus-framework-inputs.js');
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
interface Snapshot {
  tree: string;
  small: string;
  full?: string;
}
interface Subject {
  id: string;
  family: 'modern' | 'historical-pair' | 'application';
  blocked?: string;
  rule?: string;
  target?: string;
  snapshots: Record<string, Snapshot>;
  labels?: { rule: string; sources: [string, number][]; sinks: [string, number][] }[];
  hunks?: Record<string, number[][]>;
}
const [id, side, checkout, arm = 'small', engine = root] = process.argv.slice(2);
const record = JSON.parse(readFileSync(resolve(root, 'docs/qualification/uranus-3.0-results.json'), 'utf8'));
const subject: Subject | undefined = record.semanticContextCheckpoint.subjects.find((entry: Subject) => entry.id === id);
const snapshot = subject?.snapshots[side];
if (subject?.blocked) throw Error(subject.blocked);
if (!subject || !snapshot || !checkout || (arm !== 'small' && arm !== 'full') || !snapshot[arm])
  throw Error('Expected registered subject, side, bare input repository, small or full, and optional trusted engine checkout');
if (resolve(checkout) === resolve(engine)) throw Error('Select a separate trusted engine checkout');
const eligible = (path: string) => /\.(?:[cm]?[jt]sx?)$/i.test(path) &&
  !/(^|\/)(?:node_modules|vendor|dist|build|coverage|public\/vendor|tests?|__tests__|fixtures?|examples?)(\/|$)|\.min\.|\.d\.ts$/i.test(path) &&
  (subject.family !== 'modern' || !/(^|\/)(?:deno_dist|runtime_tests|playground|docs|documentation)(\/|$)|\.(?:spec|test)\.[^.]+$/i.test(path));
interface Blob { path: string; sha: string; bytes: number }
const blobs: Blob[] = [];
for (const row of git(checkout, 'ls-tree', '-rlz', snapshot.tree).split('\0')) {
  const tab = row.indexOf('\t');
  if (tab < 0) continue;
  const path = row.slice(tab + 1);
  const [mode, type, sha, size] = row.slice(0, tab).trim().split(/\s+/);
  if (['100644', '100755'].includes(mode) && type === 'blob' && Number(size) > 0 && Number(size) <= 160000 && eligible(path))
    blobs.push({ path, sha, bytes: Number(size) });
}
const byPath = (a: Blob, b: Blob) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
let chosen = blobs;
if (arm === 'full') chosen.sort(byPath);
else if (subject.family === 'application') {
  let bytes = 0, count = 0;
  chosen = blobs.filter(blob => {
    if (count >= 96 || bytes + blob.bytes > 1500000) return false;
    bytes += blob.bytes;
    count++;
    return true;
  });
} else {
  const targets = subject.target ? [subject.target] : Object.keys(subject.hunks ?? {});
  const parents = new Set(targets.map(path => posix.dirname(path)));
  const rank = (path: string) => targets.includes(path) ? 0 : parents.has(posix.dirname(path)) ? 1 : 2;
  chosen = blobs.sort((a, b) => rank(a.path) - rank(b.path) || byPath(a, b)).slice(0, 8);
  if (subject.family === 'modern') chosen.sort(byPath);
}
const digest = createHash('sha256').update(chosen.map(blob => blob.path + '\0' + blob.sha + '\n').join('')).digest('hex');
if (digest !== snapshot[arm] || chosen.length > 2500 || chosen.reduce((sum, b) => sum + b.bytes, 0) > 12000000)
  throw Error('Input scope differs from the registered snapshot');
const files = chosen.map(({ path, sha }) => ({ path, text: git(checkout, 'cat-file', 'blob', sha) }));
const { analyse } = require(resolve(engine, 'apps/api/src/modules/uranus/index.ts'));
const start = performance.now(), cpu = process.cpuUsage();
const result = analyse({ files });
const spent = process.cpuUsage(cpu);
interface Finding { rule: string; path: string; line: number; verdict: string; trace?: { path: string; line: number; role: string }[] }
const measured = (side === 'post' ? [] : subject.labels ?? []).map(label => {
  const sinks = (result.findings as Finding[]).filter(f => f.rule === label.rule &&
    label.sinks.some(([path, line]) => f.path === path && f.line === line));
  return { sink: sinks.length > 0, confirmed: sinks.some(f => f.verdict === 'confirmed'),
    sourceAndSink: sinks.some(f => f.trace?.some(s => s.role === 'entrypoint' &&
      label.sources.some(([path, line]) => s.path === path && s.line === line))) };
});
const offset = side === 'pre' ? 0 : 2;
const matches = (result.findings as Finding[]).filter(f => f.rule === subject.rule &&
  subject.hunks?.[f.path]?.some(range => range[offset] <= f.line && f.line <= range[offset + 1]));
console.log(JSON.stringify({ id, side, arm, digest, files: files.length, semantic: result.engine.traced.semantic ?? null,
  measured, hunkFindings: matches.length, confirmedHunkFindings: matches.filter(f => f.verdict === 'confirmed').length,
  elapsedMs: performance.now() - start, cpuMs: (spent.user + spent.system) / 1000, peakRSSKiB: process.resourceUsage().maxRSS }));
