# Credential exposure

## Trigger

Use this runbook when a provider credential, session material, application secret, database password, staging credential or backup key may have been disclosed.

## Containment

Choose the containment order from the exposed credential type:

- For somebody's session cookie, end that account's sessions ([runbook 08](08-account-suspension.md)).
- For `SESSION_SECRET`, put a new value on the service and redeploy. That ends every staging cookie. It ends no account's session: a session is a row in the database. Where what leaked may hold session cookies too, a log or a copy of the memory, end every account's session by the first statement of [runbook 06](06-failed-deploy-rollback.md), "Back across a migration", step 6.
- For the GitHub App's private key, delete the exposed private key in GitHub App settings before creating a replacement and putting it in the file that `NV_GITHUB_PRIVATE_KEY_FILE` names.
- For the App's client secret or webhook secret, make a new one at GitHub and replace the file that `NV_GITHUB_CLIENT_SECRET_FILE` or `NV_GITHUB_WEBHOOK_SECRET_FILE` names in the same maintenance window. Between the two, signed deliveries are refused: send them again afterwards from the App's delivery log.
- For a staging credential, take its entry out of `NV_STAGING_ACCESS` and redeploy. Its cookies end with it.
- For a database role's password, change it in the database first, then in the address the service holds.
- For a backup key, stop backup/restore operations first and preserve controlled access to the old key until every retained encrypted backup has been re-keyed or expired.

The deployment holds no secret of the identity provider: what it is given of it is public.

Do not delay the first applicable containment action while investigating unrelated credential classes. Never paste the exposed value into logs, tickets, evidence, or commands.

## Verification

Confirm at the provider that the old credential is gone, and confirm here that the old session, credential or delivery is refused.

```bash
set -euo pipefail
curl --proto '=https' --fail --silent --show-error --max-time 10 --write-out '%{http_code}\n' --output /dev/null "$NV_ALPHA_BASE_URL/healthz" | grep -qx '200'
curl --proto '=https' --fail --silent --show-error --max-time 10 --write-out '%{http_code}\n' --output /dev/null "$NV_ALPHA_BASE_URL/readyz" | grep -qx '200'
curl --proto '=https' --fail --silent --show-error --max-time 10 "$NV_ALPHA_BASE_URL/api/version"
```

## Recovery

Issue replacement credentials only after the source of exposure is removed. After a new App key, connect a test repository and scan it. After a new webhook secret, send one delivery again from GitHub and see it accepted. Never keep an exposed secret as compatibility material.

## Evidence

Record credential type, provider-side revocation time, rotations performed, what was ended, source commit, and scanner result. Record no credential value.

```bash
set -euo pipefail
node scripts/check-secrets.js
date -u +%Y-%m-%dT%H:%M:%SZ
```
