'use strict';

/*
 * Where work on this repository begins (CLAUDE.md), and how a change is verified (.claude/skills/). People and tools
 * are led by both, so both are held to what they may say:
 *
 *   - CLAUDE.md is short, copies no state (no commit, digest or run) and names no mission and no path of a machine;
 *   - what a code span names is there: a path, a script, a test program, a crate, a job; and Cargo is called as CI does;
 *   - .claude holds skills and nothing else, and a skill is text: its header gives a name and a description, nothing
 *     that grants, and nothing in it runs when it is read.
 *
 * Each rule is shown to bite on a mutated copy.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { trackedPaths } = require('./helpers/tracked-paths');

const root = path.join(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const there = file => fs.existsSync(path.join(root, file));
const MOST_LINES = 120;
const SKILL_FILE = /^\.claude\/skills\/[a-z0-9-]+\/[A-Za-z0-9_-]+\.md$/;
const { scripts } = JSON.parse(read('package.json'));
const ci = read('.github/workflows/ci.yml');
const jobs = ci + read('.github/workflows/public-alpha-alpha17.yml');
const crates = new Set([...read('Cargo.toml').matchAll(/"native\/(?:crates|apps)\/([a-z-]+)"/g)].map(match => match[1]));

/* What a code span names that is not there, or null. A span with a <placeholder>, or a word that names none of these, says nothing here. */
function absent(span) {
  const [program, ...rest] = span.split(' ');
  const script = rest[0] === 'run' ? rest[1] : rest[0];
  if (span.includes('<') || span === 'npm ci') return null;
  if (program === 'npm') return Object.hasOwn(scripts, script) ? null : `package.json has no script ${script}`;
  if (program === 'node') return there(rest[0]) ? null : `${rest[0]} is not there`;
  if (program === 'cargo') return ci.includes(`- run: ${span}\n`) ? null : `CI does not run ${span}`;
  if (/^test:/.test(span)) return Object.hasOwn(scripts, span) ? null : `package.json has no script ${span}`;
  if (/^[.\w-]+(?:\/[.\w-]*)*$/.test(span) && /[/.]/.test(span)) return there(span) ? null : `${span} is not there`;
  if (/^[a-z0-9]+(?:-[a-z0-9]+)+$/.test(span)) {
    return there(`test/${span}.test.js`) || crates.has(span) || jobs.includes(`\n  ${span}:\n`) ? null : `${span} is no test program, crate or job`;
  }
  return null;
}
const absentIn = text => [...text.matchAll(/`([^`\n]+)`/g)].map(match => absent(match[1])).filter(Boolean);

const LEFT_OUT = Object.freeze([
  [/\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,64}\b/, 'a commit or a digest'],
  [/\b\d{8,}\b/, 'the number of a run'],
  [/\bNX-?\d/, 'a mission'],
  [/(?:^|[\s`(])\/(?:home|root|tmp|Users)\//m, 'a path of a machine']
]);
function pageProblems(text) {
  const found = absentIn(text);
  const lines = text.trimEnd().split('\n').length;
  if (lines > MOST_LINES) found.push(`it has ${lines} lines, more than ${MOST_LINES}`);
  for (const [pattern, what] of LEFT_OUT) if (pattern.test(text)) found.push(`it names ${what}: ${pattern.exec(text)[0].trim()}`);
  return found;
}

function skillProblems(name, text) {
  const header = /^---\n([\s\S]*?)\n---\n/.exec(text);
  if (!header) return ['it has no header'];
  const found = absentIn(text);
  const fields = new Map(header[1].split('\n').map(line => [line.split(':', 1)[0], line.slice(line.indexOf(':') + 1).trim()]));
  if ([...fields.keys()].sort().join() !== 'description,name') found.push(`its header says more than a name and a description: ${[...fields.keys()].join(', ')}`);
  if (fields.get('name') !== name) found.push(`it is called ${fields.get('name')} and stands in ${name}`);
  if (!fields.get('description')) found.push('it does not say when it is for');
  if (/!`/.test(text)) found.push('it runs a command when it is read');
  return found;
}

const page = read('CLAUDE.md');
assert.deepStrictEqual(pageProblems(page), [], 'CLAUDE.md says only what it may, and names what is there');

const { source, paths: tracked } = trackedPaths(root);
const strangers = files => files.filter(file => file.split('/').includes('.claude') && !SKILL_FILE.test(file));
assert.deepStrictEqual(strangers(tracked), [], '.claude holds skills and nothing else');

const skills = fs.readdirSync(path.join(root, '.claude/skills'));
assert(skills.includes('verify'), 'there is a skill that says how a change is verified');
for (const name of skills) assert.deepStrictEqual(skillProblems(name, read(`.claude/skills/${name}/SKILL.md`)), [], `the skill ${name} holds`);
assert(page.includes('](.claude/skills/verify/SKILL.md)'), 'CLAUDE.md leads to it');

/* Each rule bites. */
const verify = read('.claude/skills/verify/SKILL.md');
const mutations = {
  'a page that grows': [pageProblems, `${page}${'line\n'.repeat(MOST_LINES)}`],
  'a commit copied in': [pageProblems, `${page}Main is at c003d92b.\n`],
  'a run copied in': [pageProblems, `${page}Run 32540542681 passed.\n`],
  'a mission named': [pageProblems, `${page}NX-8 is open.\n`],
  'a path of a machine': [pageProblems, `${page}See \`/home/somebody/notes\`.\n`],
  'a path that is not there': [pageProblems, `${page}See \`docs/current/NOWHERE.md\`.\n`],
  'a script that is not there': [pageProblems, `${page}Run \`npm run test:nothing\`.\n`],
  'a program that is not there': [text => skillProblems('verify', text), `${verify}Run \`no-such-program\` alone.\n`],
  'Cargo as CI does not call it': [text => skillProblems('verify', text), `${verify}Run \`cargo test --workspace\`.\n`],
  'a header that grants a tool': [text => skillProblems('verify', text), verify.replace('\n---\n', '\nallowed-tools: Bash\n---\n')],
  'a skill under another name': [text => skillProblems('check', text), verify],
  'a skill that runs when it is read': [text => skillProblems('verify', text), `${verify}!\`npm test\`\n`],
  'a skill without a header': [text => skillProblems('verify', text), verify.replace(/^---\n/, '')]
};
for (const [name, [rule, mutated]] of Object.entries(mutations)) assert(rule(mutated).length > 0, `the rules miss: ${name}`);
for (const file of ['.claude/settings.json', '.claude/hooks/start.js', '.claude/skills/verify/run.sh', 'native/.claude/skills/verify/SKILL.md']) {
  assert.deepStrictEqual(strangers([file]), [file], `the rules miss a tracked ${file}`);
}

console.log(`working context tests passed (${skills.length} skill(s), tracked paths from ${source}; ${Object.keys(mutations).length} weakenings caught)`);
