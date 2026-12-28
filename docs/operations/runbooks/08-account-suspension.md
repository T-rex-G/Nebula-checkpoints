# An account's access ended

## Trigger

Use this runbook when somebody's access has to end: an account that was taken over, a person who asks for it, or a use that the terms forbid.

## Containment

An account is found by its id at the identity provider, `user_...`, which that provider's console shows beside the person's address. The commands connect with `DATABASE_URL` as the owner role, from the operator's machine: the service's own role may not decide this.

```bash
set -euo pipefail
node scripts/identity-directory.js principal --subject "$NV_ACCOUNT_SUBJECT"
```

It prints the principal's id, its status and how many sessions it has. Then choose one. The first ends the sessions, and the person can sign in again. The second refuses every later sign-in too, until `restore`:

```bash
set -euo pipefail
node scripts/identity-directory.js revoke-sessions --principal "$NV_PRINCIPAL_ID" --actor "$NV_OPERATOR" --reason "$NV_DECISION_REASON" --confirm REVOKE
```

```bash
set -euo pipefail
node scripts/identity-directory.js suspend --principal "$NV_PRINCIPAL_ID" --actor "$NV_OPERATOR" --reason "$NV_DECISION_REASON" --confirm SUSPEND
```

For an account that was taken over, also reset the person's sign-in at the identity provider, or whoever has it signs in again.

Suspending ends the automatic scans that the account allowed, at the plane's next look. It does not take back what the account connected: the GitHub App stays installed until its owner removes it at GitHub, and that removal ends the access here.

## Verification

The same reading command shows the status and no session left. The number is read from the database, so it is the evidence that the sessions ended: never ask for the person's cookie to try it.

## Recovery

`restore` opens a suspended account again; its sessions stay ended. `close` is final. No command deletes an account's records: whoever asks for that waits for the owner's decision, and is told so.

## Evidence

Record the principal's id, the decision, who took it and why, and the times. The directory keeps the same in `nv_identity_events`, which cannot be edited. Exclude the person's name, address and cookie.

```bash
set -euo pipefail
date -u +%Y-%m-%dT%H:%M:%SZ
git rev-parse HEAD
```
