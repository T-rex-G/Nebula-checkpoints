import { lineCounter } from './manifest-text.ts';
import type { RuleFile, RuleHit } from './line-rules.ts';

/* ---- Infrastructure -------------------------------------------------------------- */

/* A line without the remark that a blank stands before: `RUN make # all`, and not `RUN echo a#b`. */
function bareLine(line: string): string {
  let at = line.indexOf('#', 1);
  while (at > 0 && !/\s/.test(line.charAt(at - 1))) at = line.indexOf('#', at + 1);
  return at > 0 ? line.slice(0, at).trimEnd() : line;
}

/*
 * A Dockerfile's final stage: does it drop root, does it pull files straight
 * from the network, does it bake a secret into a layer. Earlier build stages
 * are thrown away, so only the stage that ships is held to the USER rule.
 */
export function dockerfileFindings(file: RuleFile): RuleHit[] {
  const out: RuleHit[] = [];
  const lines = file.text.split('\n');
  let finalFrom = 0;
  let user: { name: string; line: number } | null = null;
  let nonrootBase = false;
  for (const [index, raw] of lines.entries()) {
    const line = bareLine(raw);
    const from = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i.exec(line);
    if (from) {
      finalFrom = index + 1;
      user = null;
      nonrootBase = /nonroot|rootless|chainguard/i.test(from[1] ?? '');
      continue;
    }
    const setUser = /^\s*USER\s+(\S+)/i.exec(line);
    if (setUser) user = { name: (setUser[1] ?? '').toLowerCase(), line: index + 1 };
    /* What `ADD` fetches: its first word that is no option, `ADD --chown=app https://example.com/a.tar.gz /app`. */
    const added = /^\s*ADD\s/i.test(line) && !line.includes('--checksum=') ? line.trim().split(/\s+/).slice(1).find(word => !word.startsWith('--')) : undefined;
    if (added !== undefined && /^https?:\/\//i.test(added)) out.push({ rule: 'IAC-002', line: index + 1 });
    const secret = /^\s*(ENV|ARG)\s+([A-Za-z_][\w]*)(?:\s*=\s*|\s+)(\S+)/i.exec(line);
    const [, , variable = '', value = ''] = secret ?? [];
    if (secret && /(SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET)/i.test(variable) &&
      !/^["']?\$|^["']?$/.test(value) && !/^(true|false|0|1)$/i.test(value)) out.push({ rule: 'IAC-003', line: index + 1 });
  }
  if (finalFrom && !nonrootBase && (!user || /^(root|0)(:|$)/.test(user.name))) {
    out.push({ rule: 'IAC-001', line: user ? user.line : finalFrom });
  }
  return out;
}

/* No block that says which addresses a port is open to is longer. */
const LONGEST_BLOCK = 20_000;
/* Where each `{` of a text is closed, each found once; one that never is closes nowhere. */
function closings(text: string): ReadonlyMap<number, number> {
  const closed = new Map<number, number>();
  const open: number[] = [];
  for (const { 0: sign, index } of text.matchAll(/[{}]/g)) {
    if (sign === '{') { open.push(index); continue; }
    const start = open.pop();
    if (start !== undefined) closed.set(start, index);
  }
  return closed;
}
/* The blocks of an HCL file, each with the line it opens on and its text. */
function hclBlocks(text: string, name: string): { body: string; line: number }[] {
  const lineOf = lineCounter(text);
  const closed = closings(text);
  return [...text.matchAll(new RegExp(`^[ \\t]*${name}[ \\t]*(?:=[ \\t]*)?\\{`, 'gm'))].map(match => {
    const start = match.index + match[0].length;
    return { body: text.slice(start, Math.min(closed.get(start - 1) ?? text.length, start + LONGEST_BLOCK)), line: lineOf(match.index) };
  });
}

const ADMIN_PORTS = new Set([22, 23, 3389, 5900, 3306, 5432, 1433, 1521, 6379, 11211, 27017, 9200, 5601, 2375, 2376]);

/*
 * Terraform, read as text: public bucket ACLs, admin and database ports open
 * to the whole internet, storage that is not encrypted, and databases given a
 * public address. Variables are not resolved -- a literal is judged, a
 * reference is left alone.
 */
export function terraformFindings(file: RuleFile): RuleHit[] {
  const out: RuleHit[] = [];
  const text = file.text;
  text.split('\n').forEach((line, index) => {
    const acl = /^\s*acl\s*=\s*"(public-read-write|public-read|authenticated-read)"/.exec(line);
    if (acl) out.push({ rule: 'IAC-005', line: index + 1, severity: acl[1] === 'public-read-write' ? 'critical' : 'serious' });
    if (/^\s*(encrypted|storage_encrypted|encrypt_at_rest|enable_encryption)\s*=\s*false\b/.test(line)) out.push({ rule: 'IAC-007', line: index + 1 });
    if (/^\s*publicly_accessible\s*=\s*true\b/.test(line)) out.push({ rule: 'IAC-008', line: index + 1 });
  });
  for (const block of [...hclBlocks(text, 'ingress'), ...hclBlocks(text, 'resource[ \\t]+"aws_(vpc_)?security_group_(ingress_)?rule"[ \\t]+"[^"\\n]+"')]) {
    if (!/cidr_(blocks|ipv4|ipv6)\s*=\s*(?:\[\s*)?"(0\.0\.0\.0\/0|::\/0)"/.test(block.body)) continue;
    if (/\btype\s*=\s*"egress"/.test(block.body)) continue;
    const from = Number((/from_port\s*=\s*(\d+)/.exec(block.body) || [])[1]);
    const to = Number((/to_port\s*=\s*(\d+)/.exec(block.body) || [])[1] || from);
    const protocol = (/protocol\s*=\s*"([^"]+)"/.exec(block.body) || [])[1] || 'tcp';
    const everything = protocol === '-1' || protocol === 'all' || (from === 0 && to >= 65535);
    const hit = everything || [...ADMIN_PORTS].some(port => port >= from && port <= to);
    if (Number.isFinite(from) && hit) out.push({ rule: 'IAC-006', line: block.line });
  }
  return out;
}

/*
 * Kubernetes manifests and Compose files: a container that is privileged or
 * shares the node's network, process or IPC namespace, and one allowed to run
 * as root or to escalate. Workflows are read by their own rules.
 */
export function manifestFindings(file: RuleFile): RuleHit[] {
  const out: RuleHit[] = [];
  if (!/\b(apiVersion|kind|services|containers|securityContext|privileged)\s*:/.test(file.text)) return out;
  file.text.split('\n').forEach((line, index) => {
    const bare = bareLine(line);
    if (/^\s*(-\s+)?(privileged|hostNetwork|hostPID|hostIPC)\s*:\s*true\b/.test(bare) || /^\s*network_mode\s*:\s*["']?host["']?\s*$/.test(bare)) {
      out.push({ rule: 'IAC-009', line: index + 1 });
    }
    if (/^\s*(-\s+)?(allowPrivilegeEscalation\s*:\s*true|runAsUser\s*:\s*0|runAsNonRoot\s*:\s*false)\b/.test(bare)) {
      out.push({ rule: 'IAC-010', line: index + 1 });
    }
  });
  return out;
}
