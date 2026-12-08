'use strict';
/*
 * The page's modules as the TypeScript compiler parses them, for the rules
 * that hold what neither a module's own test nor the browser can show: a
 * name the page no longer carries, a write it never makes. Each file is read
 * straight into the parser, so a rule over these trees reads no page text
 * (test/page-reads.test.js).
 */
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');

const PAGE = path.join(__dirname, '..', '..', 'apps', 'web', 'src');

/* Every source of the page: its scripts, modules and components. */
function pageFiles(dir = PAGE) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return pageFiles(full);
    return /\.(?:[cm]?js|tsx?)$/.test(entry.name) ? [full] : [];
  });
}

/* A file's syntax tree; `text`, when given, stands in for what the file holds (a rule's planted check). */
function parse(file, text) {
  const kind = /\.tsx$/.test(file) ? ts.ScriptKind.TSX : /\.ts$/.test(file) ? ts.ScriptKind.TS : ts.ScriptKind.JS;
  return ts.createSourceFile(file, text === undefined ? fs.readFileSync(file, 'utf8') : text, ts.ScriptTarget.Latest, true, kind);
}

/* Every node of a tree, parents before children. */
function walk(source, visit) {
  const go = node => {
    visit(node);
    ts.forEachChild(node, go);
  };
  go(source);
}

/* Where a node is, as the page's path and line. */
function where(source, node) {
  return `${path.relative(PAGE, source.fileName)}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
}

module.exports = { PAGE, pageFiles, parse, walk, where, ts };
