'use strict';
/*
 * The pages in WebKit, the engine of Safari and of every browser on an iPhone: `npm run test:webkit`.
 *
 * What the pages do is tested in Chromium, on a desktop and on a phone (playwright.config.js). This is one journey, to see
 * that they open, fit and work in the other engine as well. It is Playwright's build of WebKit, with the size, the touch
 * and the name of an iPhone: neither Safari itself nor a phone, which stay to be tried by hand.
 *
 * A missing WebKit is a failure and never a skipped gate: nothing here falls back to another browser.
 */
const { devices } = require('@playwright/test');
const suite = require('./playwright.config.js');

module.exports = {
  ...suite,
  testDir: './test/integration',
  testMatch: 'webkit-pages.spec.js',
  outputDir: 'test-results/webkit',
  timeout: 120_000,
  /* The slices and the path of a local Chromium are the other suite's. */
  shard: null,
  use: { ...suite.use, launchOptions: undefined },
  projects: [
    { name: 'safari', use: { ...devices['Desktop Safari'] } },
    { name: 'iphone', use: { ...devices['iPhone 14'] } }
  ]
};
