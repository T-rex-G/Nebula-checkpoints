#!/usr/bin/env node
'use strict';

/*
 * Issues a staging access credential (ADR-103), on the operator's own
 * machine.
 *
 *   node scripts/staging-access.js issue --key-id k7a1 --scope full --days 7 --out ./k7a1.credential
 *
 * The credential -- 256 bits from the operating system's generator -- is
 * written to --out alone, created with mode 0600 and never over an existing
 * file. It is never printed. What is printed is the entry the deployment
 * holds in NV_STAGING_ACCESS: the key id, the scope, the credential's SHA-256
 * digest and its expiry, none of which admits anything.
 *
 * Keep the file where the operator keeps secrets, hand it to whatever must
 * present it (a browser's unlock form, a header an egress proxy injects, the
 * monitor's repository secret), and delete it when the window closes.
 * Revoking is removing the entry; rotating is adding the new entry, moving
 * every holder to the new credential, then removing the old entry.
 */
const fs = require('node:fs');
const path = require('node:path');
const { STAGING_SCOPE_CEILING_MS, issueStagingCredential } = require('../apps/api/src/platform/config/staging-access.ts');

const DAY_MS = 24 * 60 * 60 * 1000;

function option(args, name) {
  const at = args.indexOf(name);
  return at >= 0 && at + 1 < args.length ? args[at + 1] : '';
}

function fail(message) {
  console.error(`staging-access: ${message}`);
  process.exit(2);
}

function issue(args, now = Date.now()) {
  const keyId = option(args, '--key-id');
  const scope = option(args, '--scope');
  const days = Number(option(args, '--days'));
  const out = option(args, '--out');
  if (scope !== 'full' && scope !== 'monitor') fail('--scope must be full or monitor');
  const ceilingDays = STAGING_SCOPE_CEILING_MS[scope] / DAY_MS;
  if (!Number.isInteger(days) || days < 1 || days > ceilingDays) fail(`--days must be a whole number from 1 to ${ceilingDays} for ${scope}`);
  if (!out) fail('--out must name the file the credential is written to');
  let issued;
  try { issued = issueStagingCredential({ keyId, scope, expiresAt: Math.floor((now + days * DAY_MS) / 1000) * 1000 }); } catch (error) { fail(error.message); }
  const file = path.resolve(out);
  try {
    fs.writeFileSync(file, `${issued.token}\n`, { mode: 0o600, flag: 'wx' });
  } catch (error) {
    fail(error && error.code === 'EEXIST' ? `${file} already exists; nothing was written` : `could not write ${file}`);
  }
  console.log(issued.entry);
}

const [command, ...args] = process.argv.slice(2);
if (command === 'issue') issue(args);
else fail('usage: staging-access.js issue --key-id <4-16 lowercase letters or digits> --scope <full|monitor> --days <n> --out <file>');
