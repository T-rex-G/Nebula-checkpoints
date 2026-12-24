/*
 * What an analysis thread (audit-worker.ts) posted, read as what it ran. It
 * crosses the thread boundary by structured clone from this module's own
 * engine, so what is checked is the protocol, not the engine: the parts the
 * audit reads before it passes the rest through. Anything else fails the
 * audit, as reading those parts of it would have. The interactive audit
 * (code-audit-service.ts) and the scan worker (scan-worker.ts) read it alike.
 */
import { isFields } from '../../../platform/values/fields.ts';
import type { analyse } from './audit-engine.ts';
import type { Scan } from '../domain/code-audit.ts';

export type Analysis = ReturnType<typeof analyse>;
export function isAnalysis(value: unknown): value is Analysis {
  return isFields(value) && Array.isArray(value.components) && isFields(value.dependencyStatus) && isFields(value.advisoryStatus);
}
export function isScan(value: unknown): value is Scan {
  return isFields(value) && Array.isArray(value.raw) && Array.isArray(value.packages);
}
export function posted<T>(value: unknown, accept: (candidate: unknown) => candidate is T): T {
  if (!accept(value)) throw new TypeError('The audit worker answered something that is not what it was asked for');
  return value;
}
