/*
 * What the bundled packages' own licence files leave out or get wrong, and
 * the code adapted from other authors, for the licenses.txt the build writes
 * beside the page (vite.config.js). Each note says only what its source
 * shows: test/licence-notices.test.js reads the font's own copyright from the
 * font file and the adapted code's notice from its source.
 */

/* A note added after a package's licence text, by package name. */
export const PACKAGE_NOTES = Object.freeze({
  /*
   * Fontsource's licence file names "Google Inc."; the font files say whose
   * the font is. They are Fontsource's subsets of the font, served under the
   * font's name: whether that use of the Reserved Font Name is allowed is an
   * open question for the owner's legal review (OFL FAQ 2.6), not settled here.
   */
  '@fontsource-variable/source-code-pro':
    'The font files themselves carry this copyright notice: "© 2023 Adobe (http://www.adobe.com/), with Reserved Font Name ‘Source’". ' +
    'The notice above is the packager\'s copy of the licence. The files served here are Fontsource\'s subsets of the font.',
  /* Offered under either licence; this product takes it under Apache-2.0. */
  dompurify: 'Used here under the Apache License, Version 2.0, one of the two licences it is offered under (MPL-2.0 OR Apache-2.0).'
});

/* First-party files that adapt someone else's code: each keeps its author's notice in its leading legal comment. */
export const ADAPTED_CODE = Object.freeze([
  Object.freeze({
    file: 'src/visualizations/light-waves.ts',
    what: 'The striped waves of the ground: wave geometry adapted from Striped Waves by Sabo Sugi, on CodePen, ' +
      'where public pens are MIT licensed. The author\'s notice, as the source keeps it:'
  })
]);

/* The notice a file keeps in its leading legal comment (a comment opened with /*!), as written, without the comment's margin. */
export function legalNotice(source) {
  const match = /^\/\*!([\s\S]*?)\*\//.exec(String(source).trimStart());
  if (!match) throw new Error('The file keeps no leading legal comment');
  return match[1].split('\n').map(line => line.replace(/^\s*\* ?/, '')).join('\n').trim();
}
