'use strict';
const { defineConfig, devices } = require('@playwright/test');
const localChromium = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined;
const launchOptions = localChromium ? {
  executablePath: localChromium,
  args: ['--no-sandbox', '--disable-dev-shm-usage']
} : undefined;
/*
 * CI runs the suite as parallel jobs, each naming its slice (NV_E2E_SHARD=2/4).
 * Unset, the whole suite runs, which is what a local run wants. A malformed
 * value stops the run: a slice that silently became the whole suite, or none
 * of it, would report a pass for tests that never ran.
 */
function shardFrom(value) {
  if (!value) return null;
  const match = /^([1-9]\d*)\/([1-9]\d*)$/.exec(value);
  if (!match || Number(match[1]) > Number(match[2])) {
    throw new Error(`NV_E2E_SHARD must read current/total, such as 2/4; got ${JSON.stringify(value)}`);
  }
  return { current: Number(match[1]), total: Number(match[2]) };
}

module.exports = defineConfig({
  testDir: './test/e2e',
  /*
   * The server's TypeScript (apps/, packages/) is ECMAScript modules that Node
   * runs by stripping types, as the server does, and the browser fixtures load
   * it that way too. Playwright's own compiler would turn it into CommonJS,
   * where `import.meta` -- which apps/api/src/entrypoint.ts needs to find the
   * worker files beside it -- cannot be written.
   */
  build: { external: ['**/apps/**', '**/packages/**'] },
  /* One test at a time, but a slice is made of tests and not of files: nearly all of them stand in one file. */
  fullyParallel: true,
  workers: 1,
  shard: shardFrom(process.env.NV_E2E_SHARD),
  /*
   * Which archive this run is of, as whoever starts it says, and what it runs on: a report is believed only of the
   * archive that it names (scripts/qualification-record.js), as the program matrix's report is (src/test-matrix.js).
   * Playwright gives each project this as its own, and a report merged from slices keeps the projects of all of them.
   */
  metadata: { subjectHash: process.env.NV_STAGING_SUBJECT_SHA256 || null, nodeVersion: process.version },
  timeout: 30000,
  expect: { timeout: 7000 },
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:21852',
    /*
     * The device these tests run on asks for dark. The page's appearance is
     * the device's until a reader chooses one, so a test that says nothing of
     * the theme runs in dark; one about the light theme chooses it, and the
     * ones about following the device say what the device asks for.
     */
    colorScheme: 'dark',
    trace: 'retain-on-failure',
    serviceWorkers: 'allow',
    launchOptions
  },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'], launchOptions } },
    { name: 'mobile', use: { ...devices['Pixel 5'], launchOptions } }
  ],
  /*
   * The built files alone, at the addresses the server gives them. The page and every answer of the API are the
   * tests' own, under the policy the server sends; the server itself starts only with a database and an identity
   * provider, and is asked by the programs in test/.
   */
  webServer: {
    command: 'node scripts/build-web.js && node node_modules/vite/bin/vite.js preview apps/web --host 127.0.0.1 --port 21852 --strictPort',
    url: 'http://127.0.0.1:21852/theme-boot.js',
    timeout: 60000,
    reuseExistingServer: false
  }
});
