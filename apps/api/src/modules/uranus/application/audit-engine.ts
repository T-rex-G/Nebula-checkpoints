import { POLICY_PATH, readAuditPolicy } from '../../kepler/domain.ts';
import { detectInText, PATH_RULES, RULE_NARRATION } from '../../quasar/domain.ts';
import { ownEntry } from '../../../platform/values/fields.ts';
import { LIMITS, extensionOf, selectFiles as selectWith, type AuditLimits, type Selection, type ReaderSkip, type TreeEntry } from '../domain/audit-files.ts';
import { readable } from '../domain/audit-text.ts';
import { analyse as analyseWith, plainForm as plainWith, scanRules as scanWith, type AnalyseInput, type AuditFile, type AuditPorts, type Scan } from '../domain/code-audit.ts';

/*
 * The audit wired to what it stands on: Exposure's detectors and what it
 * says of each, and Kepler's audit policy. The analysis receives them as
 * ports, so its decisions never depend on how another module is built; here
 * they are the real ones, and these are the functions the rest of the server
 * calls.
 */
export const AUDIT_PORTS: AuditPorts = Object.freeze({
  detectSecrets: (text: string) => detectInText({ text }).candidates,
  narrationOf: (rule: string) => ownEntry(RULE_NARRATION, rule),
  pathRuleOf: (path: string) => PATH_RULES.find(rule => rule.extensions.includes(extensionOf(path)))?.rule,
  readAuditPolicy
});

/* Which files an audit reads, the repository's own audit policy among the first. */
export function selectFiles<E extends TreeEntry>(entries: readonly E[], limits: AuditLimits = LIMITS, providerSkips: readonly ReaderSkip[] = []): Selection<E> {
  return selectWith(entries, limits, POLICY_PATH, providerSkips);
}

/* Each file as the rules and the tracer read it, its endless runs shortened (audit-text.ts). */
const readableFiles = (files: readonly AuditFile[]): AuditFile[] => files.map(file => (typeof file.text === 'string' ? { ...file, text: readable(file.text) } : file));

export function analyse(input: AnalyseInput) {
  return analyseWith({ ...input, files: readableFiles(input.files) }, AUDIT_PORTS);
}

/* The programs of these files in the form that they are traced in, made by `until`. */
export const plainForm = (files: readonly AuditFile[], until: number): ReturnType<typeof plainWith> => plainWith(readableFiles(files), until);

export function scanRules(files: readonly AuditFile[] | null | undefined): Scan {
  return scanWith(files && readableFiles(files), AUDIT_PORTS);
}
