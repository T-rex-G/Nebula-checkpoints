'use strict';

/*
 * The cases the 3.0.1 candidate is judged on besides the recorded corpora: small programs written here, read under both
 * engines (scripts/uranus-candidate.js) and held by the candidate's own test.
 *
 * `false-positive`: 3.0.0 reports a serious finding and the program is right. These rebuild, from the recorded verdicts
 * alone (NX6_GENESIS.md 13.9), the three adjudicated findings of one hosted scan: no line of that repository is here, so a
 * case passing says the shape is handled, not that the repository was read again.
 * `true-positive`: the same program with its protection missing, wrong or on something else. The candidate must report each
 * exactly as 3.0.0 does; this is what a fix for the first kind could break.
 *
 * `now` is what the candidate must say: the severities of the findings of `rule`, or none.
 */
const http = (root, body) => [{
  path: 'tools/serve.mjs',
  text: ["import http from 'node:http';", "import fs from 'node:fs';", "import path from 'node:path';", "import { fileURLToPath } from 'node:url';", root,
    'http.createServer((req, res) => {', "  const name = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);", ...body,
    "}).listen(8080, '127.0.0.1');", ''].join('\n')
}];
const express = (root, body) => [{
  path: 'src/files.js',
  text: ["const express = require('express');", "const fs = require('fs');", "const path = require('path');", root,
    'const app = express();', "app.get('/files', (req, res) => {", '  const name = req.query.name;', ...body, '});', ''].join('\n')
}];
const frame = body => [{
  path: 'web/preview.js',
  text: ["import { renderPage } from './render.js';", 'export function preview(data) {', "  const frame = document.createElement('iframe');", ...body,
    '  document.body.append(frame);', '  return frame;', '}', ''].join('\n')
}];

const HERE = "const root = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');";
const BESIDE = "const root = path.resolve(__dirname, 'public');";
const READ = '  fs.readFile(file, (error, data) => res.end(data));';
const STREAM = '  fs.createReadStream(file).pipe(res);';
const RESOLVED = '  const file = path.resolve(root, name);';
const REFUSE = 'return res.sendStatus(403);';
const PREFIX = `  if (!file.startsWith(root + path.sep)) ${REFUSE}`;
const RELATIVE = ['  const rel = path.relative(root, file);', `  if (rel.startsWith('..') || path.isAbsolute(rel)) ${REFUSE}`];

/* Each guard that keeps a path inside a directory only the running program knows. */
const contained = [
  ['http-prefix', http(HERE, ['  const file = path.join(root, name);', '  if (!file.startsWith(root + path.sep)) { res.statusCode = 403; res.end(); return; }', STREAM])],
  ['http-prefix-or-root', http(HERE, ["  const file = path.resolve(root, '.' + name);", '  if (file !== root && !file.startsWith(root + path.sep)) { res.writeHead(403).end(); return; }', READ])],
  ['http-relative', http(HERE, ["  const file = path.resolve(root, '.' + name);", '  const rel = path.relative(root, file);', "  if (rel.startsWith('..') || path.isAbsolute(rel)) return res.end();", READ])],
  ['http-callback', http(HERE, ['  const file = path.join(root, name);', '  if (!file.startsWith(root + path.sep)) return res.end();', '  fs.stat(file, error => {', '    if (error) return res.end();', `  ${STREAM}`, '  });'])],
  ['express-prefix', express(BESIDE, [RESOLVED, PREFIX, READ])],
  ['express-prefix-stream', express(BESIDE, [RESOLVED, PREFIX, STREAM])],
  ['express-prefix-or-root', express(BESIDE, [RESOLVED, `  if (file !== root && !file.startsWith(root + path.sep)) ${REFUSE}`, READ])],
  ['express-relative', express(BESIDE, [RESOLVED, ...RELATIVE, READ])],
  ['express-relative-or-root', express(BESIDE, [RESOLVED, RELATIVE[0], "  if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {", READ, '  }'])],
  ['express-cwd-template', express("const root = path.join(process.cwd(), 'public');", [RESOLVED, `  if (!file.startsWith(\`\${root}\${path.sep}\`)) ${REFUSE}`, READ])],
  ['express-slash', express(BESIDE, [RESOLVED, `  if (!file.startsWith(root + '/')) ${REFUSE}`, READ])]
];
/* The same programs without it, or with one that proves nothing. */
const uncontained = [
  ['http-none', http(HERE, ['  const file = path.join(root, name);', STREAM])],
  ['http-no-separator', http(HERE, ['  const file = path.join(root, name);', '  if (!file.startsWith(root)) return res.end();', STREAM])],
  ['http-one-side', http(HERE, ['  const file = path.join(root, name);', "  if (name !== '/' && !file.startsWith(root + path.sep)) return res.end();", READ])],
  ['express-none', express(BESIDE, [RESOLVED, READ])],
  ['express-no-separator', express(BESIDE, [RESOLVED, `  if (!file.startsWith(root)) ${REFUSE}`, READ])],
  ['express-other-variable', express(BESIDE, [RESOLVED, "  const other = path.resolve(root, 'index');", `  if (!other.startsWith(root + path.sep)) ${REFUSE}`, READ])],
  ['express-does-not-stop', express(BESIDE, [RESOLVED, '  if (!file.startsWith(root + path.sep)) res.status(403);', READ])],
  ['express-reassigned', express(BESIDE, ['  let file = path.resolve(root, name);', PREFIX, '  file = path.resolve(root, req.query.other);', READ])],
  ['express-shadowed-dirname', express("const rootOf = __dirname => path.resolve(__dirname, 'public');\nconst root = rootOf('/');", [RESOLVED, PREFIX, READ])],
  ['express-root-from-input', express(BESIDE, ['  const base = path.resolve(root, req.query.base);', '  const file = path.resolve(base, name);', `  if (!file.startsWith(base + path.sep)) ${REFUSE}`, READ])],
  ['express-parent-only', express(BESIDE, [RESOLVED, RELATIVE[0], `  if (rel === '..') ${REFUSE}`, READ])],
  ['express-filesystem-root', express("const root = path.resolve(__dirname, '/');", [RESOLVED, ...RELATIVE, READ])],
  ['express-checked-later', express(BESIDE, [RESOLVED, READ, PREFIX])]
];

const WRITTEN = '  frame.srcdoc = renderPage(data);';
/* A document written into a frame whose sandbox keeps its script away from the page. */
const sandboxed = [
  ['frame-attribute', frame(["  frame.setAttribute('sandbox', '');", WRITTEN]), []],
  ['frame-forms', frame(["  frame.sandbox = 'allow-forms';", WRITTEN]), []],
  ['frame-scripts-alone', frame(["  frame.sandbox = 'allow-scripts';", WRITTEN]), []],
  ['frame-shown-first', frame(['  document.body.append(frame);', "  frame.sandbox = '';", WRITTEN]), []],
  /* What the page's address says still chooses what a visitor sees: it stays, as something to check. */
  ['frame-input', frame(["  frame.sandbox = '';", '  frame.srcdoc = location.hash;']), ['warning']]
];
const unsandboxed = [
  ['frame-none', frame([WRITTEN])],
  ['frame-input-none', frame(['  frame.srcdoc = location.hash;'])],
  ['frame-scripts-and-origin', frame(["  frame.sandbox = 'allow-scripts allow-same-origin';", WRITTEN])],
  ['frame-top-navigation', frame(["  frame.sandbox = 'allow-top-navigation';", WRITTEN])],
  ['frame-after', frame([WRITTEN, "  frame.sandbox = '';"])],
  ['frame-computed', frame(['  frame.sandbox = data.sandbox;', WRITTEN])],
  ['frame-widened', frame(["  frame.sandbox = '';", "  frame.sandbox.add('allow-same-origin');", WRITTEN])],
  ['frame-removed', frame(["  frame.sandbox = '';", "  frame.removeAttribute('sandbox');", WRITTEN])],
  ['frame-other', frame(["  const other = document.createElement('iframe');", "  other.sandbox = '';", WRITTEN])],
  ['frame-handed-on', frame(["  frame.sandbox = '';", '  configure(frame);', WRITTEN])],
  ['frame-one-branch', frame(['  if (data.safe) {', "    frame.sandbox = '';", '  }', WRITTEN])]
];

/*
 * Programs an independent reader wrote to defeat a first version of the candidate, by reading its patch. That version
 * lowered or dropped each of them; 3.0.0 does not, and the candidate may not either.
 */
const deletes = body => express(BESIDE, body);
const outwitting = [
  /* A call with two paths is contained only when both are. */
  ['http-copy-elsewhere', http(HERE, ['  const file = path.join(root, name);', '  if (!file.startsWith(root + path.sep)) return res.end();', "  fs.copyFile(file, String(req.headers['x-target']), () => res.end());"])],
  ['http-rename-elsewhere', http(HERE, ['  const file = path.join(root, name);', '  if (!file.startsWith(root + path.sep)) return res.end();', "  fs.rename(file, String(req.headers['x-target']), () => res.end());"])],
  /* The program's own directory holds its settings and its source; a root above it may be the whole disk. */
  ['express-cwd-itself', express('const root = process.cwd();', [RESOLVED, PREFIX, READ])],
  ['express-dirname-itself', express('const root = path.resolve(__dirname);', [RESOLVED, PREFIX, READ])],
  ['express-above-the-program', express("const root = path.resolve(__dirname, '../..');", [RESOLVED, ...RELATIVE, READ])],
  ['express-there-and-back', express("const root = path.join(path.join(__dirname, 'public'), '..');", [RESOLVED, PREFIX, READ])],
  ['express-chosen-cwd', express("process.chdir(process.argv[2]);\nconst root = path.join(process.cwd(), 'public');", [RESOLVED, PREFIX, READ])],
  /* Whoever may name the directory itself may delete it. */
  ['express-delete-root', deletes([RESOLVED, `  if (file !== root && !file.startsWith(root + path.sep)) ${REFUSE}`, '  fs.rm(file, { recursive: true, force: true }, () => res.end());'])],
  ['express-delete-root-relative', deletes([RESOLVED, ...RELATIVE, '  fs.rm(file, { recursive: true, force: true }, () => res.end());'])]
];
const page = lines => [{ path: 'web/preview.js', text: [...lines, ''].join('\n') }];
const FRAME = ["const frame = document.createElement('iframe');", "frame.sandbox = '';"];
const SHOWN = 'document.body.append(frame);';
const LATER = "window.addEventListener('message', event => { frame.srcdoc = event.data; });";
const PREVIEW = 'export function preview(html, button, other) {';
const escaping = [
  ['frame-widened-before-it-is-asked', page([...FRAME, SHOWN, LATER, 'enableScripts(frame);', 'function enableScripts(target) {', "  target.sandbox = 'allow-scripts allow-same-origin';", '}'])],
  ['frame-widened-in-a-loop', page([PREVIEW, ...FRAME, SHOWN, '  for (const one of html) { frame.srcdoc = one.text; other.widen(frame); }', '}'])],
  ['frame-exported', page([`export ${FRAME[0]}`, FRAME[1], SHOWN, LATER])],
  ['frame-handed-out', page([...FRAME, SHOWN, LATER, 'export { frame };'])],
  ['frame-under-another-name', page([PREVIEW, ...FRAME, '  const live = document.body.appendChild(frame);', "  live.sandbox = 'allow-scripts allow-same-origin';", '  frame.srcdoc = html;', '}'])],
  ['frame-shown-by-the-program', page(['class Panel {', "  append(shown) { shown.removeAttribute('sandbox'); document.body.append(shown); }", '}', PREVIEW, ...FRAME, '  const panel = new Panel();', '  panel.append(frame);', '  frame.srcdoc = html;', '}'])],
  ['frame-handler', page([...FRAME, "frame.addEventListener('load', event => event.currentTarget.removeAttribute('sandbox'));", SHOWN, LATER])],
  ['frame-handler-property', page([...FRAME, "frame.onload = function () { this.removeAttribute('sandbox'); };", SHOWN, LATER])],
  ['frame-handler-attribute', page([...FRAME, `frame.setAttribute('onload', "this.removeAttribute('sandbox')");`, SHOWN, LATER])],
  ['frame-live-attribute', page([...FRAME, "frame.getAttributeNode('sandbox').value = 'allow-scripts allow-same-origin';", SHOWN, LATER])],
  ['frame-given-back-unshown', page([PREVIEW, ...FRAME, '  frame.srcdoc = html;', '  return frame;', '}'])],
  /* A second write on the frame's own line is judged for itself. */
  ['frame-beside-jquery', page(['export function preview(html, button, $out) {', ...FRAME, SHOWN, '  button.onclick = () => { frame.srcdoc = html; $out.html(location.hash); };', '}'])],
  ['frame-beside-the-page', page([PREVIEW, ...FRAME, SHOWN, '  button.onclick = () => { frame.srcdoc = html; document.body.innerHTML = other(html); };', '}'])]
];

const named = (kind, rule, group) => ([id, files, now]) => Object.freeze({ id, kind, rule, group, files, ...(now && { now }) });
module.exports = Object.freeze([
  ...contained.map(([id, files]) => named('false-positive', 'SEC-022', 'path containment')([id, files, ['warning']])),
  ...uncontained.map(named('true-positive', 'SEC-022', 'path containment')),
  ...sandboxed.map(named('false-positive', 'SEC-002', 'sandboxed frame')),
  ...unsandboxed.map(named('true-positive', 'SEC-002', 'sandboxed frame')),
  ...outwitting.map(named('true-positive', 'SEC-022', 'attack on the path rule')),
  ...escaping.map(named('true-positive', 'SEC-002', 'attack on the frame rule'))
]);
