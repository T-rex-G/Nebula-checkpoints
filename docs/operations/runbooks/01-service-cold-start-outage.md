# Service cold start or outage

## Trigger

Use this runbook when `/healthz` is unavailable, returns a non-200 response, or the service does not become live within the recorded Render cold-start window.

## Containment

Do not redeploy until a Render wake-up is distinguished from a failed deploy.

A site that `NV_STAGING_ACCESS` closes answers everything but `/healthz` with 401. There, give each other command of these runbooks `--header "@$NV_STAGING_HEADER_FILE"`: a file that only you may read, with the one line `x-nv-staging-token: <credential>`. So the credential is in no command and no log.

```bash
set -euo pipefail
curl --proto '=https' --fail --silent --show-error --max-time 10 --write-out '%{http_code}\n' --output /dev/null "$NV_ALPHA_BASE_URL/healthz" | grep -qx '200'
curl --proto '=https' --fail --silent --show-error --max-time 10 --write-out '%{http_code}\n' --output /dev/null "$NV_ALPHA_BASE_URL/readyz" | grep -qx '200'
```

If health becomes available while readiness remains unavailable, continue with the Neon runbook. If the process repeatedly restarts or health never appears, treat the active deploy as failed.

## Verification

Ask which release answers. A cold start may make an answer slower. It must not change it.

```bash
set -euo pipefail
curl --proto '=https' --fail --silent --show-error --max-time 10 "$NV_ALPHA_BASE_URL/api/version"
```

## Recovery

It is over when health, readiness and version have answered twice with no restart in between: `/healthz` names each start by its `bootId`. Roll back only through the failed-deploy runbook.

## Evidence

Record UTC start/end times, Render deploy identifier, restart count, the answer of `/api/version`, source commit, and whether the event was a cold wake or failed deploy.

```bash
set -euo pipefail
date -u +%Y-%m-%dT%H:%M:%SZ
git rev-parse HEAD
```
