'use strict';

/*
 * Static identifier resolution.
 *
 * `node --check` proves that each file parses. It does not prove that every
 * referenced name resolves, and a name that does not resolve parses cleanly and
 * throws only when its code path runs. `no-undef` closes that gap.
 *
 * The browser application is ES modules under apps/web and packages/contracts:
 * a module sees only what it imports and the platform's own globals. The page
 * publishes nothing on window (ADR-092), so no name of its own is declared
 * here: a test program's page callback that reached for one stays an error.
 */

const globals = require('globals');
const tseslint = require('typescript-eslint');

const RULES = Object.freeze({ 'no-undef': 'error' });
const ERASABLE_SYNTAX = Object.freeze([
  { selector: 'TSEnumDeclaration', message: 'Erasable syntax only: an enum is code, not a type (ADR-088).' },
  { selector: 'TSModuleDeclaration[kind="namespace"]', message: 'Erasable syntax only: no namespaces (ADR-088).' },
  { selector: 'TSModuleDeclaration[kind="module"][id.type!="Literal"]', message: 'Erasable syntax only: no namespaces (ADR-088).' }
]);
const SERVER_BOUNDARY = Object.freeze({ group: ['**/apps/api/**', '**/api/src/**'], message: 'The page never imports the server.' });
const EARLIER_STORES = 'The workspace uses nothing the earlier application kept in a browser; only legacy-browser-data.ts names it, to count it.';

module.exports = [
  {
    ignores: [
      'node_modules/**',
      'dist/**',
      'coverage/**',
      'playwright-report/**',
      'test-results/**',
      /* the benchmark's applications: deliberately flawed code the engine reads, never code this repository runs */
      'test/fixtures/uranus-benchmark/**'
    ]
  },
  {
    name: 'nebulavisory/node-commonjs',
    files: [
      'eslint.config.js',
      'playwright*.config.js',
      'src/**/*.js',
      'scripts/**/*.js',
      'ci/**/*.js',
      'test/**/*.js'
    ],
    ignores: ['test/e2e/**', 'test/integration/app-fixture.js', 'scripts/design-review.js', 'scripts/accessibility-audit.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'commonjs',
      globals: { ...globals.node }
    },
    rules: RULES
  },
  {
    /* Node programs whose page callbacks are serialized into the browser. */
    name: 'nebulavisory/browser-test-programs',
    files: ['test/e2e/**/*.js', 'test/integration/app-fixture.js', 'scripts/design-review.js', 'scripts/accessibility-audit.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'commonjs',
      globals: {
        ...globals.node,
        ...globals.browser
      }
    },
    rules: RULES
  },
  {
    /* Classic, blocking, and first: it decides the theme of the first paint. */
    name: 'nebulavisory/theme-boot',
    files: ['apps/web/public/theme-boot.js'],
    languageOptions: { ecmaVersion: 2024, sourceType: 'script', globals: { ...globals.browser } },
    rules: RULES
  },
  {
    /*
     * The TypeScript areas (ADR-087, ADR-088). The compiler resolves names, so
     * no-undef stands down; what lint adds is what strict mode alone allows:
     * no explicit any, no comment that silences the compiler, type-only
     * imports written as such (Node strips them, so they must be marked), and
     * the boundaries the import-graph test also holds. A namespace is code in
     * every spelling (`namespace X`, `module X`, declared or not); a module's
     * types may still be added to (`declare module 'react'`), like the global
     * scope's, since both are types only.
     */
    name: 'nebulavisory/typescript',
    files: ['apps/**/*.ts', 'apps/**/*.tsx', 'packages/**/*.ts'],
    languageOptions: { parser: tseslint.parser, ecmaVersion: 2024, sourceType: 'module' },
    plugins: { '@typescript-eslint': tseslint.plugin },
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/ban-ts-comment': ['error', { 'ts-expect-error': true, 'ts-ignore': true, 'ts-nocheck': true, 'ts-check': false }],
      '@typescript-eslint/consistent-type-imports': ['error', { fixStyle: 'separate-type-imports' }],
      'no-restricted-syntax': ['error', ...ERASABLE_SYNTAX]
    }
  },
  {
    /*
     * A promise is awaited, handled, or marked as let go. A single-use guard
     * -- a step-up grant, an OAuth state, a restore authorization -- answers
     * through a promise, and one left unawaited is truthy: the request goes on
     * as if the guard had said yes, and its refusal becomes an unhandled
     * rejection that ends the process. These rules ask the type checker, so
     * they hold for every call in the server, the contracts and the page's
     * TypeScript, not for a list of names. The page holds them module by
     * module as Phase E rebuilds it in TypeScript.
     */
    name: 'nebulavisory/promises',
    files: ['apps/api/src/**/*.ts', 'packages/contracts/src/**/*.ts', 'apps/web/src/**/*.ts', 'apps/web/src/**/*.tsx'],
    languageOptions: { parserOptions: { projectService: true, tsconfigRootDir: __dirname } },
    rules: {
      '@typescript-eslint/no-floating-promises': ['error', { ignoreVoid: true }],
      '@typescript-eslint/no-misused-promises': ['error', { checksVoidReturn: false }],
      '@typescript-eslint/await-thenable': 'error'
    }
  },
  {
    name: 'nebulavisory/contracts-boundary',
    files: ['packages/**/*.ts'],
    rules: { 'no-restricted-imports': ['error', { patterns: [{ group: ['**/apps/**'], message: 'The contracts are shared; they import neither application.' }] }] }
  },
  {
    name: 'nebulavisory/web-boundary',
    files: ['apps/web/**/*.ts', 'apps/web/**/*.tsx'],
    rules: { 'no-restricted-imports': ['error', { patterns: [SERVER_BOUNDARY] }] }
  },
  {
    /*
     * The account page and the workspace use nothing the earlier application
     * kept in a browser (NX-2 closure): they import none of its offline work
     * and name none of its stores. Only legacy-browser-data.ts names them, to
     * count them; the naming test keeps the queue's database name to the files
     * it records. This block repeats the rules it narrows, since the last
     * block to set a rule decides it.
     */
    name: 'nebulavisory/account-isolation',
    files: ['apps/web/src/account/**/*.ts', 'apps/web/src/account/**/*.tsx'],
    ignores: ['apps/web/src/account/legacy-browser-data.ts'],
    rules: {
      'no-restricted-imports': ['error', { patterns: [SERVER_BOUNDARY, { group: ['**/features/workbench/**'], message: EARLIER_STORES }] }],
      'no-restricted-syntax': ['error', ...ERASABLE_SYNTAX,
        { selector: 'Literal[value=/nv_(draft|offline_repos):/]', message: EARLIER_STORES },
        { selector: 'TemplateElement[value.raw=/nv_(draft|offline_repos):/]', message: EARLIER_STORES }]
    }
  },
  {
    name: 'nebulavisory/build-configuration',
    files: ['apps/web/vite.config.js'],
    languageOptions: { ecmaVersion: 2024, sourceType: 'module', globals: { ...globals.node } },
    rules: RULES
  }
];
