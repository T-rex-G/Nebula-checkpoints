'use strict';

/*
 * An analysis thread that first holds its own event loop for as long as the
 * test says, then runs the module it was asked to (audit-worker.ts) on the
 * work it was given: a CPU-heavy analysis that takes the same time on every
 * machine (test/scan-worker.test.js). Started as a worker with argv
 * [module, milliseconds].
 */
const [file, busyMs] = process.argv.slice(2);
const until = Date.now() + Number(busyMs);
while (Date.now() < until) {
  /* Busy: nothing else runs on this thread until the time is up. */
}
require(file);
