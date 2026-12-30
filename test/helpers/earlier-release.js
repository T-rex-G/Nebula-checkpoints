'use strict';
/*
 * What an earlier release wrote, written out here because no code of this
 * release writes it any more.
 *
 * It keyed what a person kept by a digest of the provider's ids, and before
 * that by one of the login. The database still derives the first
 * (nv_identity_derived_key, 035), and the identity directory still holds,
 * shows and removes what is kept under either, until a later migration takes
 * the tables away.
 */
const crypto = require('node:crypto');
const { hashJson } = require('../../apps/api/src/platform/values/stable-hash.ts');

const person = (id, login) => ({ providerAccountId: id, login });

/* The person behind an account and the connection it is: the account itself, or for a GitHub App whoever authorized it. */
function providerSubject(account) {
  const app = account.authMethod === 'github-app';
  return {
    provider: 'github', authority: 'github.com', subject: String(app ? account.authorizedById : account.providerAccountId), login: app ? account.authorizedByLogin : account.login,
    connection: app ? `app:${account.installationId}:${account.installationAccountId}:${account.authorizedById}` : `account:${account.providerAccountId}`
  };
}

/* The key derived from what no rename changes. */
function keyOf({ authMethod, installationId, installationAccountId, authorizedById, providerAccountId }) {
  const at = { provider: 'github', authority: 'github.com' };
  return authMethod === 'github-app'
    ? hashJson({ domain: 'nv-provider-identity/github-app-connection/v1', ...at, authMethod, installationId, installationAccountId, authorizedById })
    : hashJson({ domain: 'nv-alpha-provider-identity/account/v1', ...at, providerAccountId });
}

/* The key an earlier release still derived from the login. */
const loginKey = login => hashJson({ provider: 'github', baseUrl: '', login });

/* A sign-in as the directory is asked to admit it. */
const request = account => ({ subject: providerSubject(account), issuedKey: keyOf(account), legacyKeys: [loginKey(account.login)] });

const digest = (algorithm, value) => crypto.createHash(algorithm).update(value).digest('hex');

/* An audit with three findings and two components, and an exposure scan that saw two findings, kept under one key for one repository. */
async function keepScans(query, { identityKey, owner, repo }) {
  const [audit, scan, commit] = [crypto.randomUUID(), crypto.randomUUID(), digest('sha1', repo)];
  const of = ['github', 'github.com', owner, repo, identityKey];
  await query(`INSERT INTO nv_code_audits(audit_id,provider,authority,owner_login,repo_name,identity_key,ref_name,commit_sha,engine_version,audited_at,score,grade,category_ids,category_scores,
      critical_count,serious_count,warning_count,to_confirm_count,waived_count,exploited_count,risk_urgent,risk_high,risk_moderate,risk_low,
      files_read,files_eligible,coverage_complete,components_total,findings_total,findings_stored)
    VALUES ($1,$2,$3,$4,$5,$6,'refs/heads/main',$7,'2.5.0',now(),80,'B','{security}','{80}',0,3,0,0,0,0,0,0,3,0,9,9,true,2,3,3)`, [audit, ...of, commit]);
  await query(`INSERT INTO nv_code_audit_findings(audit_id,finding_id,rule,category,severity,verdict,file_path,line_number)
    SELECT $1,repeat(n::text,24),'CA-001','security','serious','confirmed','src/app.js',n FROM generate_series(1,3) n`, [audit]);
  await query(`INSERT INTO nv_code_audit_components(audit_id,ecosystem,package_name,package_version,direct,dev) VALUES ($1,'npm','left','1.0.0',true,false),($1,'npm','right','1.0.0',false,true)`, [audit]);
  await query(`INSERT INTO nv_exposure_scans(scan_id,provider,authority,owner_login,repo_name,identity_key,requested_by,ref_name,commit_sha,rules_version,engine_version,fingerprint_key_version,config_version,
      state,coverage,idempotency_key,retain_until,finished_at)
    VALUES ($1,$2,$3,$4,$5,$6,'fixture','refs/heads/main',$7,1,1,1,1,'complete','complete',$8,now()+interval '30 days',now())`, [scan, ...of, commit, `idem-${commit.slice(0, 12)}`]);
  for (const n of [1, 2]) {
    const fingerprint = digest('sha256', `${repo}:${n}`);
    await query(`INSERT INTO nv_exposure_findings(provider,authority,owner_login,repo_name,identity_key,fingerprint,fingerprint_key_version,rules_version,engine_version,rule,file_path,placeholder)
      VALUES ($1,$2,$3,$4,$5,$6,1,1,1,'github-token','config.js','<github-token #1>')`, [...of, fingerprint]);
    await query(`INSERT INTO nv_exposure_observations(scan_id,fingerprint,occurrence_count,occurrence_lines,occurrence_columns) VALUES ($1,$2,1,'{4}','{11}')`, [scan, fingerprint]);
  }
}

module.exports = { person, providerSubject, keyOf, loginKey, request, keepScans, sha1: value => digest('sha1', value) };
